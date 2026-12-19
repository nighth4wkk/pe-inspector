.PHONY: parser dev test check clean
parser:
	$(MAKE) -C vendor/pe-parser CFLAGS='-Wall -Wextra -Wformat=2 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -Iinclude' LDLIBS='-lcrypto -pie -Wl,-z,relro,-z,now'
dev: parser
	python3 -m backend.dev
test: parser
	python3 -m unittest discover -s tests -t . -v
check: test
	node --check frontend/app.js
clean:
	$(MAKE) -C vendor/pe-parser clean
