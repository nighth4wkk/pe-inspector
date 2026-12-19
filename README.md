# PE Inspector

Inspect Windows `.exe` files in your browser. PE Inspector uses [PE-Parser](https://github.com/nighth4wkk/PE-Parser), a C parser, to read PE32 and PE32+ files without executing them.

This is an AI-assisted project based on a PE parser I wrote in C.


![PE Inspector showing the overview of a sample PE32+ executable](docs/pe-inspector.png)

## What you can inspect

- **Headers:** architecture, subsystem, COFF timestamp, entry point and image base.
- **Sections:** virtual addresses, file offsets, sizes and flags.
- **Imports and exports:** DLL dependencies, imports by name or ordinal, and named exports.
- **File hashes and JSON:** copy SHA-256 or MD5 fingerprints, or download the full report.

## Quick start

On Linux with Docker and Compose v2, run this from the repository root:

```sh
docker compose up -d --build
```

Open [localhost:8080](http://localhost:8080). Drop in an `.exe` file up to 20 MiB, or click **«Попробовать на тестовом PE»** to generate and inspect a sample. The web interface is in Russian.

The service binds to localhost by default. To change the bind address or port, copy [`.env.example`](.env.example) to `.env`. Run the same Compose command after changing the source, and use `docker compose down` to stop the service.

## Local development

Install Python 3.12 or later and the C build dependencies. On Debian or Ubuntu:

```sh
sudo apt-get install build-essential libssl-dev libseccomp2
make dev
```

The development server listens on [127.0.0.1:8000](http://127.0.0.1:8000). Run `make test` for the integration tests, or `make check` to also check JavaScript syntax with Node.js. On Windows, use WSL2 or Docker with Linux containers.

## API

```sh
curl --fail http://localhost:8080/api/analyze \
  -H 'Content-Type: application/octet-stream' \
  -H 'X-Filename: example.exe' \
  --data-binary @example.exe > report.json
```

The request body is the raw file. See [API.md](API.md) for the response format and error codes.

## How it works

The browser sends the file to the Python API. The API checks the PE headers, runs the C parser in a per-request temporary directory, and returns its report. The service keeps no analysis history.

The parser accepts up to 96 sections, 64 named exports, 128 imported DLLs, and 255 imports per DLL. The report lists resources by RVA and size; it does not unpack them or assess whether a file is malicious.

The bundled parser is based on [PE-Parser at `c1b3368`](https://github.com/nighth4wkk/PE-Parser/commit/c1b336814f240f6df47254e902d9216e68ab8077). See [parser changes](patches/README.md), [deployment and isolation](SECURITY.md), and [test coverage](VALIDATION.md).
