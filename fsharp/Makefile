.PHONY: build test test-plugins check-core check-trim deps clean inspect

export DOTNET_CLI_TELEMETRY_OPTOUT = 1
export DOTNET_NOLOGO = 1

# voxgig/omni runs the shared spec for the tests. It is a checkout rather than
# a package: $OMNI_HOME, or one of the usual places.
OMNI := $(shell \
  for d in "$$OMNI_HOME" ../../omni ../../../omni /workspace/omni /home/user/omni; do \
    if [ -n "$$d" ] && [ -f "$$d/fsharp/src/Omni.fsproj" ]; then \
      (cd "$$d" && pwd); break; \
    fi; \
  done)

# voxgig/plugin is what the library is built on, and is a checkout as well:
# $PLUGIN_HOME, or one of the usual places, or the clone that `deps` makes. So
# it is looked for at each use, not once.
PLUGIN ?= $(shell \
  for d in "$$PLUGIN_HOME" ../../plugin ../../../plugin ../.plugin \
           /workspace/plugin /home/user/plugin; do \
    if [ -n "$$d" ] && [ -f "$$d/fsharp/src/Plugin.fsproj" ]; then \
      (cd "$$d" && pwd); break; \
    fi; \
  done)

PLUGIN_REPO ?= https://github.com/voxgig/plugin

WITHPLUGIN = -v q --nologo -p:PluginPath=$(PLUGIN)/fsharp/src/Plugin.fsproj

deps:
	@if [ -n "$(PLUGIN)" ]; then \
	  echo "voxgig/plugin: $(PLUGIN)"; \
	else \
	  echo "voxgig/plugin: fetching $(PLUGIN_REPO) into ../.plugin"; \
	  git clone --quiet --depth 1 $(PLUGIN_REPO) ../.plugin; \
	fi

build: deps
	dotnet build cli -c Release $(WITHPLUGIN)

# `make test ONLY=vault` runs the cases whose name holds that text.
test: deps
	@test -n "$(OMNI)" || { echo "sekreto: voxgig/omni not found - set OMNI_HOME" >&2; exit 1; }
	dotnet build test $(WITHPLUGIN) -p:OmniPath=$(OMNI)/fsharp/src/Omni.fsproj
	dotnet test/bin/Debug/net8.0/sekretotest.dll $(if $(ONLY),"$(ONLY)")

test-plugins:
	@$(MAKE) --no-print-directory test ONLY="seam:"

# The core builds with the plugins left out, and names no type that only a
# plugin needs: two cases read that from the assembly, the second from the
# plugins' own, to show that the first would see one.
check-core: deps
	dotnet build src $(WITHPLUGIN)
	@$(MAKE) --no-print-directory test ONLY="core:"

# All the plugins are one assembly, so a program that passes one of them has
# them all, until it is published trimmed. Not a part of `test`: it fetches the
# runtime it is published with.
TRIMMED = trim/out/Voxgig.Sekreto.Plugins.FSharp.dll
WHOLE = plugins/bin/Release/net8.0/Voxgig.Sekreto.Plugins.FSharp.dll

check-trim: deps
	@rm -rf trim/out trim/bin trim/obj
	dotnet publish trim -c Release $(WITHPLUGIN) -o trim/out
	./trim/out/TrimConsumer
	@for name in Hashicorp Sigv4 Aws Doppler Child Skmv; do \
	  grep -qa "$$name" $(WHOLE) || { echo "sekreto: no $$name to trim" >&2; exit 1; }; \
	  case "$$name" in Hashicorp) continue ;; esac; \
	  if grep -qa "$$name" $(TRIMMED); then \
	    echo "sekreto: a program that names hashicorp alone carries $$name" >&2; exit 1; \
	  fi; \
	  echo "trimmed: $$name"; \
	done
	@grep -qa Hashicorp $(TRIMMED) && echo "kept: Hashicorp"

clean:
	rm -rf src/bin src/obj plugins/bin plugins/obj cli/bin cli/obj test/bin test/obj
	rm -rf trim/bin trim/obj trim/out

inspect:
	@dotnet --version
	@echo "omni: $(OMNI)"
	@echo "plugin: $(PLUGIN)"
