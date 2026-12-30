DESTDIR ?=
ID = io.github.mouhand_kaddo.Culvert
SHARE = $(DESTDIR)/usr/share
HELPER = $(DESTDIR)/usr/lib/culvert/culvert-helper
RUNNER = CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER

.PHONY: build run check integration tour keyring install uninstall

build:
	cargo build --release --locked -p culvert -p culvert-helper

run: build
	target/release/culvert

check:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked

integration:
	tests/integration/run.sh

tour:
	CULVERT_TOUR_PICTURES="$(CURDIR)/docs/screenshots" $(RUNNER)="$(CURDIR)/tests/virtual-display.sh" \
		cargo test --locked -p culvert -- --ignored tour

keyring:
	$(RUNNER)="$(CURDIR)/tests/virtual-display.sh $(CURDIR)/tests/with-keyring.sh" \
		cargo test --locked -p culvert -- --ignored sign_ins

install:
	install -Dm 755 target/release/culvert $(DESTDIR)/usr/bin/culvert
	install -Dm 755 target/release/culvert-helper $(HELPER)
	install -Dm 644 data/$(ID).desktop $(SHARE)/applications/$(ID).desktop
	install -Dm 644 data/$(ID).svg $(SHARE)/icons/hicolor/scalable/apps/$(ID).svg
	install -Dm 644 data/$(ID)-off.svg $(SHARE)/icons/hicolor/scalable/apps/$(ID)-off.svg
	install -Dm 644 data/$(ID).policy $(SHARE)/polkit-1/actions/$(ID).policy

uninstall:
	rm -f $(DESTDIR)/usr/bin/culvert $(HELPER) $(SHARE)/applications/$(ID).desktop
	rm -f $(SHARE)/icons/hicolor/scalable/apps/$(ID).svg $(SHARE)/icons/hicolor/scalable/apps/$(ID)-off.svg $(SHARE)/polkit-1/actions/$(ID).policy
