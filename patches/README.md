# PE-Parser changes

The bundled sources in [`vendor/pe-parser`](../vendor/pe-parser/) come from [nighth4wkk/PE-Parser at `c1b3368`](https://github.com/nighth4wkk/PE-Parser/commit/c1b336814f240f6df47254e902d9216e68ab8077) and already include [`pe-parser-web.patch`](pe-parser-web.patch).

The patch adds bounds checks for headers, tables and strings; fixes JSON output for empty tables; and handles imports by ordinal. Named export addresses come from the Export Address Table. Bytes above `0x7F` in PE names are written as `\u00XX` escapes without guessing their original encoding.

The CLI still takes `parser <file> -json` and writes `output.json` to its working directory. The web API gives each invocation a separate directory.

To apply the patch to a clean checkout of the upstream commit, run from that checkout:

```sh
patch -p1 < /path/to/pe-parser-web.patch
make
```
