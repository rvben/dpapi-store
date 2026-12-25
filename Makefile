.PHONY: check toolchain msrv-toolchain msrv fmt fmt-check lint lint-windows test bridge-check bridge-test bootstrap-test ci-verdict release-tag-check publish-dry-run publish github-release wsl-rust test-real-wsl real-wsl clean

WINDOWS_TARGET := x86_64-pc-windows-msvc
BRIDGE_CHECK_DIR := target/bridge-check
BRIDGE_TEST_DIR := target/bridge-test
# The C# between the $$source here-string markers of src/bridge.ps1.
BRIDGE_SOURCE = awk "{sub(/\r\$$/,\"\")} /^\\\$$source = @'\$$/{f=1;next} /^'@\$$/{f=0} f" src/bridge.ps1

check: fmt-check lint lint-windows test bridge-check bridge-test

# Installs the toolchain, components and targets rust-toolchain.toml pins.
toolchain:
	rustup toolchain install

# The rust-version Cargo.toml declares, checked with that exact toolchain.
MSRV := $(shell sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml)

msrv-toolchain:
	rustup toolchain install $(MSRV) --profile minimal

msrv:
	cargo +$(MSRV) check --locked --all-features --all-targets

fmt:
	cargo fmt

fmt-check:
	cargo fmt -- --check

# Twice: with test-support, and as the library consumers build, where
# code only the fake bridge or the tests use must not be left over.
lint:
	cargo clippy --all-features --all-targets -- -D warnings
	cargo clippy --no-default-features --lib -- -D warnings

# The native backend and its tests, type-checked from any host.
lint-windows:
	cargo clippy --all-features --all-targets --target $(WINDOWS_TARGET) -- -D warnings
	cargo clippy --no-default-features --lib --target $(WINDOWS_TARGET) -- -D warnings

# On Unix: the fake-bridge, lock, refresh and migration suites. On Windows:
# the native store suite with real DPAPI.
test:
	cargo test --all-features

# The bridge's bootstrap in real PowerShell, launched as the bridge is.
# BOOTSTRAP_TEST_POWERSHELL names the PowerShell (default: pwsh on PATH).
# The bridge module builds on Unix only, and a filter that matches no test
# passes, so the target fails unless the one test ran and passed.
bootstrap-test:
	@out=$$(BOOTSTRAP_TEST_POWERSHELL=$${BOOTSTRAP_TEST_POWERSHELL:-pwsh} cargo test --lib -- \
		--ignored --exact bridge::tests::the_bootstrap_runs_a_framed_script_in_powershell 2>&1); \
	status=$$?; printf '%s\n' "$$out"; \
	if [ $$status -ne 0 ]; then exit $$status; fi; \
	printf '%s\n' "$$out" | grep -q '^test result: ok\. 1 passed' || { \
		echo "bootstrap-test: the test did not run; it builds on Unix hosts only (run it in WSL)" >&2; exit 1; }

# The bridge's C# compiled as Windows PowerShell 5.1 compiles it.
bridge-check:
	rm -rf $(BRIDGE_CHECK_DIR)
	mkdir -p $(BRIDGE_CHECK_DIR)
	cp tools/bridge-check.csproj $(BRIDGE_CHECK_DIR)/
	$(BRIDGE_SOURCE) > $(BRIDGE_CHECK_DIR)/Bridge.cs
	test -s $(BRIDGE_CHECK_DIR)/Bridge.cs
	@if grep -nE 'DateTime\.(UtcNow|Now)' $(BRIDGE_CHECK_DIR)/Bridge.cs | grep -v '// wall-clock: file age$$'; then \
		echo "bridge-check: a deadline on the wall clock moves with clock changes; use Stopwatch"; exit 1; fi
	dotnet build $(BRIDGE_CHECK_DIR)/bridge-check.csproj --nologo -v quiet

# The bridge's response writer and name rules, run on any host
# (tools/bridge-test).
bridge-test:
	rm -rf $(BRIDGE_TEST_DIR)
	mkdir -p $(BRIDGE_TEST_DIR)
	cp tools/bridge-test/bridge-test.csproj tools/bridge-test/Program.cs $(BRIDGE_TEST_DIR)/
	$(BRIDGE_SOURCE) > $(BRIDGE_TEST_DIR)/Bridge.cs
	test -s $(BRIDGE_TEST_DIR)/Bridge.cs
	dotnet run --project $(BRIDGE_TEST_DIR)/bridge-test.csproj --nologo -v quiet

# The required check in CI: passes only when every job it waits for
# succeeded. RESULTS holds their results, separated by spaces.
ci-verdict:
	@test -n "$(strip $(RESULTS))" || { echo "no job results given"; exit 1; }
	@for r in $(RESULTS); do \
		test "$$r" = success || { echo "a check did not pass: $(RESULTS)"; exit 1; }; \
	done
	@echo "All checks passed: $(RESULTS)"

# Release: TAG (vX.Y.Z) must name the version in Cargo.toml.
release-tag-check:
	@test -n "$(TAG)" || { echo "release-tag-check: TAG is not set" >&2; exit 1; }
	@version=$$(sed -n 's/^version = "\(.*\)"$$/\1/p' Cargo.toml | head -1); \
	test -n "$$version" || { echo "release-tag-check: no version in Cargo.toml" >&2; exit 1; }; \
	test "$(TAG)" = "v$$version" || { echo "release-tag-check: $(TAG) is not v$$version" >&2; exit 1; }

# Packages the crate and builds it from the tarball, as crates.io will.
publish-dry-run:
	cargo publish --locked --dry-run

# Publishes to crates.io with CARGO_REGISTRY_TOKEN. A version crates.io
# already has counts as published, so a re-run of the release converges.
publish:
	@test -n "$$CARGO_REGISTRY_TOKEN" || { echo "publish: CARGO_REGISTRY_TOKEN is empty" >&2; exit 1; }
	@if out=$$(cargo publish --locked 2>&1); then printf '%s\n' "$$out"; else \
		printf '%s\n' "$$out"; \
		printf '%s\n' "$$out" | grep -q 'is already uploaded' || exit 1; \
		echo "publish: crates.io already has this version"; \
	fi

# The GitHub release for TAG, unless it exists.
github-release:
	@test -n "$(TAG)" || { echo "github-release: TAG is not set" >&2; exit 1; }
	@if gh release view "$(TAG)" >/dev/null 2>&1; then echo "github-release: $(TAG) exists"; \
	else gh release create "$(TAG)" --verify-tag --title "$(TAG)" --generate-notes; fi

# Inside a fresh WSL distro: installs rustup unless cargo is already there
# (a failed download fails the target); rust-toolchain.toml then selects
# the toolchain on first use.
wsl-rust:
	@if command -v cargo >/dev/null || test -x "$$HOME/.cargo/bin/cargo"; then \
		echo "cargo is already installed"; \
	else \
		installer=$$(curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs) \
			&& sh -c "$$installer" rustup-init -y --profile minimal --default-toolchain none; \
	fi

# Inside a WSL distro with interop: the store against the real bridge,
# PowerShell and DPAPI. Writes under the Windows user's local application
# data folder, tool name dpapi-store-selftest, and removes what it wrote.
test-real-wsl:
	PATH="$$HOME/.cargo/bin:$$PATH" cargo test --all-features --test real_wsl -- --ignored --test-threads 1 --nocapture

# On Windows with WSL 2, from a normal (not elevated) window: the full
# real-WSL check in two throwaway Alpine distros (tools/real-wsl/run.ps1).
real-wsl:
	powershell -NoProfile -ExecutionPolicy Bypass -File tools/real-wsl/run.ps1

clean:
	cargo clean
