"""PE Inspector WSGI API. Only Python's standard library is needed for development."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
PARSER = Path(os.environ.get('PARSER_PATH', ROOT / 'vendor/pe-parser/parser')).resolve()
MAX_UPLOAD = 20 * 1024**2
MAX_RESULT = 4 * 1024**2
PARSER_TIMEOUT = 6
REVISION = 'c1b336814f240f6df47254e902d9216e68ab8077+web-fixes'
SLOTS = threading.BoundedSemaphore(2)
LOG = logging.getLogger('pe-inspector')


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


def validate_pe(path: Path) -> list[dict]:
    """Cheap structural checks before handing input to native code. Not a full validator."""
    size = path.stat().st_size
    with path.open('rb') as f:
        def read_at(offset, count):
            if offset < 0 or offset + count > size:
                raise APIError(422, 'invalid_pe', 'Заголовки PE выходят за границы файла.')
            f.seek(offset)
            data = f.read(count)
            if len(data) != count:
                raise APIError(422, 'invalid_pe', 'Файл обрезан.')
            return data
        dos = read_at(0, 64)
        if dos[:2] != b'MZ':
            raise APIError(422, 'invalid_pe', 'Не найдена сигнатура MZ.')
        offset = struct.unpack_from('<I', dos, 60)[0]
        nt = read_at(offset, 24)
        if nt[:4] != b'PE\0\0':
            raise APIError(422, 'invalid_pe', 'Не найдена сигнатура PE.')
        sections, opt_size = struct.unpack_from('<H', nt, 6)[0], struct.unpack_from('<H', nt, 20)[0]
        if sections > 96:
            raise APIError(422, 'parser_limit', 'Парсер поддерживает не более 96 секций.')
        opt = read_at(offset + 24, opt_size)
        if len(opt) < 2:
            raise APIError(422, 'invalid_pe', 'Отсутствует Optional Header.')
        magic = struct.unpack_from('<H', opt)[0]
        base = {0x10b: 96, 0x20b: 112}.get(magic)
        if base is None or len(opt) < base + 24:
            raise APIError(422, 'invalid_pe', 'Некорректный Optional Header PE32 / PE32+.')
        count = struct.unpack_from('<I', opt, base-4)[0]
        if count > 16 or base + count * 8 > opt_size:
            raise APIError(422, 'invalid_pe', 'Некорректный размер Data Directories.')
        table = read_at(offset + 24 + opt_size, sections * 40)
        for i in range(sections):
            raw_size, raw_offset = struct.unpack_from('<II', table, i * 40 + 16)
            if raw_size and raw_offset + raw_size > size:
                raise APIError(422, 'invalid_pe', 'Данные секции выходят за границы файла.')
        names = ['Export', 'Import', 'Resources']
        return [dict(name=name, rva=f'0x{rva:X}', size=length)
                for i, name in enumerate(names[:min(count, 3)])
                for rva, length in [struct.unpack_from('<II', opt, base + i * 8)]]


def _schema(report):
    if not isinstance(report, dict):
        return False
    if any(not isinstance(report.get(k), dict) for k in ('file', 'headers', 'hashes', 'exports')):
        return False
    if any(not isinstance(report.get(k), list) for k in ('sections', 'imports')):
        return False
    return isinstance(report['exports'].get('functions'), list)


def run_parser(sample: Path, cwd: Path) -> dict:
    if not PARSER.is_file() or not os.access(PARSER, os.X_OK):
        raise APIError(503, 'parser_unavailable', 'Парсер не собран. Выполните make или Docker build.')
    try:
        with (cwd / 'stderr.log').open('wb') as errors:
            process = subprocess.Popen(
                [sys.executable, '-I', str(ROOT / 'backend/runner.py'), str(PARSER), 'sample.exe'],
                cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=errors, start_new_session=True,
                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
            )
            try:
                code = process.wait(timeout=PARSER_TIMEOUT)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise APIError(504, 'parser_timeout', 'Превышено время анализа файла.')
        if code != 0:
            # A known validation failure is a client error; launcher failure is a server error.
            if code == 1:
                LOG.error('Parser launcher failed')
                raise APIError(503, 'parser_unavailable', 'Не удалось запустить изолированный парсер.')
            raise APIError(422, 'parser_rejected', 'Парсер отклонил повреждённый файл или достиг своего лимита.')
        output = cwd / 'output.json'
        if not output.is_file() or output.is_symlink() or output.stat().st_size > MAX_RESULT:
            raise APIError(502, 'invalid_parser_output', 'Парсер не создал допустимый JSON.')
        try:
            report = json.loads(output.read_text(encoding='utf-8'),
                                parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
        except (UnicodeError, ValueError, RecursionError):
            raise APIError(502, 'invalid_parser_output', 'Парсер вернул некорректный JSON.')
        if not _schema(report):
            raise APIError(502, 'invalid_parser_output', 'Структура JSON парсера не соответствует контракту.')
        return report
    except OSError:
        LOG.exception('Parser process I/O failed')
        raise APIError(503, 'parser_unavailable', 'Ошибка запуска парсера.')


def analyze(environ):
    if environ.get('HTTP_TRANSFER_ENCODING'):
        raise APIError(400, 'invalid_request', 'Transfer-Encoding не поддерживается API.')
    try:
        length = int(environ.get('CONTENT_LENGTH', ''))
    except (TypeError, ValueError):
        raise APIError(411, 'length_required', 'Нужен Content-Length.')
    if length <= 0:
        raise APIError(400, 'empty_file', 'Выберите непустой файл.')
    if length > MAX_UPLOAD:
        raise APIError(413, 'file_too_large', 'Максимальный размер файла — 20 МиБ.')
    if environ.get('CONTENT_TYPE', '').split(';')[0].lower() != 'application/octet-stream':
        raise APIError(415, 'unsupported_media_type', 'Ожидается application/octet-stream.')
    filename = unquote(environ.get('HTTP_X_FILENAME', 'sample.exe'), errors='replace')
    filename = filename.replace('\\', '/').rsplit('/', 1)[-1]
    if not filename.lower().endswith('.exe') or len(filename) > 200 or any(ord(c) < 32 for c in filename):
        raise APIError(400, 'invalid_filename', 'Нужно имя файла с расширением .exe (до 200 символов).')
    if not SLOTS.acquire(blocking=False):
        raise APIError(503, 'busy', 'Все обработчики заняты. Повторите запрос через несколько секунд.')
    start = time.monotonic()
    try:
        # Fixed filenames inside a fresh directory: upstream always writes ./output.json.
        with tempfile.TemporaryDirectory(prefix='pe-inspector-') as directory:
            cwd = Path(directory)
            sample = cwd / 'sample.exe'
            remaining = length
            with sample.open('xb') as f:
                while remaining:
                    chunk = environ['wsgi.input'].read(min(65536, remaining))
                    if not chunk:
                        raise APIError(400, 'incomplete_upload', 'Загрузка файла прервалась.')
                    f.write(chunk)
                    remaining -= len(chunk)
            directories = validate_pe(sample)
            report = run_parser(sample, cwd)
            report['file']['path'] = filename  # Never expose a server-side path.
            return {'meta': {'filename': filename, 'size': length, 'parser_revision': REVISION,
                             'duration_ms': round((time.monotonic()-start)*1000)},
                     'data': report, 'directories': directories}
    finally:
        SLOTS.release()


STATUS = {200: 'OK', 400: 'Bad Request', 404: 'Not Found', 405: 'Method Not Allowed',
          411: 'Length Required', 413: 'Payload Too Large', 415: 'Unsupported Media Type',
          422: 'Unprocessable Entity', 500: 'Internal Server Error', 502: 'Bad Gateway',
          503: 'Service Unavailable', 504: 'Gateway Timeout'}


def application(environ, start_response):
    request_id = uuid.uuid4().hex
    status, content_type = 200, 'application/json; charset=utf-8'
    extra = []
    try:
        method, path = environ.get('REQUEST_METHOD'), environ.get('PATH_INFO', '/')
        if path == '/api/health' and method == 'GET':
            if not PARSER.is_file() or not os.access(PARSER, os.X_OK):
                raise APIError(503, 'parser_unavailable', 'Parser binary unavailable')
            payload = {'status': 'ok', 'max_upload_bytes': MAX_UPLOAD, 'parser_revision': REVISION}
        elif path == '/api/analyze' and method == 'POST':
            payload = analyze(environ)
        elif path in ('/api/analyze', '/api/health'):
            extra.append(('Allow', 'POST' if path == '/api/analyze' else 'GET'))
            raise APIError(405, 'method_not_allowed', 'Метод не поддерживается.')
        elif path in ('/', '/app.js', '/styles.css') and method == 'GET':
            name = {'/': 'index.html', '/app.js': 'app.js', '/styles.css': 'styles.css'}[path]
            content_type = {'index.html': 'text/html; charset=utf-8', 'app.js': 'text/javascript; charset=utf-8',
                            'styles.css': 'text/css; charset=utf-8'}[name]
            body = (ROOT / 'frontend' / name).read_bytes()
            payload = None
        else:
            raise APIError(404, 'not_found', 'Адрес не найден.')
    except APIError as e:
        status = e.status
        payload = {'error': {'code': e.code, 'message': e.message, 'request_id': request_id}}
        if status in (503, 504):
            extra.append(('Retry-After', '3'))
    except Exception:
        LOG.exception('Unhandled request error id=%s', request_id)
        status, payload = 500, {'error': {'code': 'internal_error', 'message': 'Внутренняя ошибка сервера.',
                                         'request_id': request_id}}
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode('utf-8')
    headers = [('Content-Type', content_type), ('Content-Length', str(len(body))),
               ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
               ('X-Request-ID', request_id), ('Referrer-Policy', 'no-referrer'),
               ('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                "frame-ancestors 'none'; form-action 'self'")]
    start_response(f'{status} {STATUS[status]}', headers + extra)
    return [body]
