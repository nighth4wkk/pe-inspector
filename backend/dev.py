"""Local development only. Production uses Gunicorn behind Nginx."""
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server
from backend.app import application


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(20)
        return connection, address


if __name__ == '__main__':
    with make_server('127.0.0.1', 8000, application, server_class=Server) as server:
        print('PE Inspector: http://127.0.0.1:8000', flush=True)
        server.serve_forever()
