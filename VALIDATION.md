# Testing

Run the C build, Python integration tests, and JavaScript syntax check:

```sh
make check
```

The tests generate PE32 and PE32+ files and invoke the bundled C parser through the Linux launcher. They cover sections, named and ordinal imports, named exports, empty tables, non-ASCII names, invalid inputs, timeouts, concurrent requests, and temporary-file cleanup. Launcher tests verify that it blocks socket creation and `fork`, limits address space, and disables core dumps.

Create a sample for a manual browser or API check:

```sh
python3 scripts/create_sample.py /tmp/example.exe --bits 64
```

This generates a file for the parser. It does not need to be executed.

## Sanitizer smoke test

Build a separate binary with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
gcc -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined \
  -Ivendor/pe-parser/include vendor/pe-parser/src/*.c -lcrypto -o /tmp/pe-parser-asan
python3 scripts/smoke_sanitizers.py --parser /tmp/pe-parser-asan
```

The script runs the binary directly because the launcher's address-space limit is incompatible with ASan. It disables LeakSanitizer and checks a small, deterministic set of inputs.

## Compose

`docker compose config --quiet` validates the configuration without starting containers. To check the running stack, use `docker compose up -d --build`, open [localhost:8080](http://localhost:8080), and analyze the built-in sample.
