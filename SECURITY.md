# File handling and deployment

PE Inspector reads uploaded `.exe` files as data. It runs the C parser in a separate process and never executes the uploaded file.

## Request and process limits

- Nginx and the API limit uploads to 20 MiB. The API checks PE headers and section ranges before invoking the parser.
- Each request gets a private temporary directory and a fixed input filename, `sample.exe`. The submitted filename is used only in the report. The API removes the directory when the request finishes or fails.
- The default Gunicorn configuration uses one worker and allows two concurrent analyses. Further requests receive HTTP 503 when both slots are busy.
- The launcher limits CPU time to 3 seconds, address space to 256 MiB, file size to 4 MiB, and open descriptors to 32. It disables core dumps. The API kills the parser's process group after a 6-second wall-clock timeout.
- The launcher sets `no_new_privs` and loads a Linux seccomp denylist that blocks socket creation, spawning child processes, and `ptrace`, among other operations. It refuses to run the parser if the filter fails to load.
- In Compose, the API runs as a non-root user with a read-only root filesystem, no Linux capabilities, and no published port. Nginx and the API use `tmpfs` for temporary files. Files left after an abrupt API shutdown may remain until the container restarts.
- The frontend renders report data as text and does not store uploads in browser storage.

## Isolation boundary

The parser and API share a UID and filesystem within the API container. Seccomp limits selected system calls; it does not isolate files between jobs. The service has no built-in authentication or per-user quotas.

For a private deployment, restrict access at the network or proxy layer. For a service that accepts arbitrary public uploads, run each parse job in a separate disposable environment with its own filesystem and no network access. Keep the Docker socket outside the parser environment.

## HTTPS

The [Caddyfile](deploy/Caddyfile) is an example host-level HTTPS proxy. Replace `example.com` with your domain, point DNS at the server, and leave the Compose web port bound to `127.0.0.1:8080`. If you use another reverse proxy, allow a 20 MiB request body and set its upstream timeout above Nginx's 12-second read timeout.

Behind an outer proxy, Nginx applies upload rate limits to the immediate peer by default. To rate-limit by client IP, configure real-IP handling to trust only your proxy.
