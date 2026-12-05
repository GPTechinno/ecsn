# ECSN: the firmware for a network, on the emulated STM32H747I-DISCO or on a board.
#
# Networks: signet and mainnet (from floresta-chain's assumed accumulator, against the public
# Utreexo bridge 1.231.31.3), regtest (from genesis, against utreexod on the host: 10.0.2.2 from
# the emulated board); mainnet by default. `ECSN_PEER` in the environment replaces the peer. Each
# network has its own firmware build (`firmware/target/<network>`), and the emulator its own flash
# image (`<network>.bin` in `$XDG_DATA_HOME/ecsn-emu-disco`, picked from the firmware), since a
# chain store holds one network: `--qspi FILE` forces another file.
#
#   just emu                             mainnet, the window
#   just emu-headless signet 120         120 s of virtual time, logs on stdout
#   just emu signet --volatile           extra options go to the emulator
#   just build-fw                        the mainnet firmware alone
#   just flash signet                    on a board, through its ST-LINK (probe-rs)
#   just punch-test f767                 the hole-punching test on a NUCLEO board
#   just punch-pair                      both NUCLEO boards for a test away, then just punch-flash h743
#   just punch-netns same                hole punching through Linux NATs in namespaces

set shell := ["bash", "-euo", "pipefail", "-c"]

elf := "thumbv7em-none-eabihf/release/ecsn-firmware"

# Lists the recipes.
default:
    @{{ just_executable() }} --list

# The firmware's build settings for `network`, as shell exports.
[private]
env network:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ network }}" in
        signet) echo "export ECSN_NETWORK=signet ECSN_ASSUME_UTREEXO=1 ECSN_PEER=${ECSN_PEER:-1.231.31.3:38333}" ;;
        mainnet) echo "export ECSN_NETWORK=bitcoin ECSN_ASSUME_UTREEXO=1 ECSN_PEER=${ECSN_PEER:-1.231.31.3:8333}" ;;
        regtest) echo "export ECSN_NETWORK=regtest ECSN_PEER=${ECSN_PEER:-10.0.2.2:18444}" ;;
        *) echo "unknown network {{ network }}: signet, mainnet or regtest" >&2; exit 1 ;;
    esac

# Builds the firmware for `network` into firmware/target/<network>.
build-fw network="mainnet":
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$({{ just_executable() }} env {{ network }})"
    devenv shell -- bash -c 'cd firmware && CARGO_TARGET_DIR=target/{{ network }} cargo build --release'

# Runs the firmware for `network` on the emulated board, in its window.
emu network="mainnet" *args: (build-fw network)
    cd ecsn-emu-disco && devenv shell -- cargo run --release -- --elf ../firmware/target/{{ network }}/{{ elf }} {{ args }}

# The same without a window, for `seconds` of virtual time kept to the wall clock.
emu-headless network="mainnet" seconds="60" *args: (build-fw network)
    cd ecsn-emu-disco && devenv shell -- cargo run --release -- --headless --realtime --seconds {{ seconds }} --elf ../firmware/target/{{ network }}/{{ elf }} {{ args }}

# Builds the firmware for `network` and runs it on a board through its ST-LINK (probe-rs).
flash network="mainnet":
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$({{ just_executable() }} env {{ network }})"
    devenv shell -- bash -c 'cd firmware && CARGO_TARGET_DIR=target/{{ network }} cargo run --release'

# The hole-punching coordinator's own deployment (a Cloudflare Worker): its WebSocket for the
# network `ecsn`, plain for the boards, and its owner's key, which enrolls our nodes.
coordinator := "ws://hole-punching-coordinator.nebula-miner.workers.dev/v1/ecsn"
owner := env_var("HOME") / ".config/hpc/ecsn.owner"

# `hpc`, the coordinator's tool (keys, enrollments, a local coordinator and STUN server), built
# by its flake into target/hpc.
[private]
hpc:
    @[ -x target/hpc/bin/hpc ] || nix build github:GPTechinno/hole-punching-coordinator --out-link target/hpc

# The hole-punching test on a NUCLEO-144 board through its ST-LINK: `board` h743 (NUCLEO-H743ZI2)
# or f767 (NUCLEO-F767ZI), or disco on the emulated STM32H747I-DISCO (in its window);
# PUNCH_COORDINATOR, PUNCH_COORDINATOR_KEY, PUNCH_ENROLLMENT, PUNCH_SECRET and PUNCH_PARTNER in the
# environment.
punch-test board="h743":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ board }}" in
        h743) chip=STM32H743ZITx ;;
        f767) chip=STM32F767ZITx ;;
        disco) chip= ;;
        *) echo "unknown board {{ board }}: h743, f767 or disco" >&2; exit 1 ;;
    esac
    elf=target/{{ board }}/thumbv7em-none-eabihf/release/ecsn-punch-test
    devenv shell -- bash -c "cd punch-test \
        && cargo build --release --no-default-features --features {{ board }} --target-dir target/{{ board }}"
    if [ -z "$chip" ]; then
        cd ecsn-emu-disco && devenv shell -- cargo run --release -- --volatile --elf ../punch-test/$elf
    else
        devenv shell -- probe-rs run --chip "$chip" punch-test/$elf
    fi

# The two boards of a hole-punching test away from here, each behind its own NAT, against the
# coordinator (`coordinator`, a ws:// URL): a key each in punch-test/keys (made once, kept out of
# git), enrolled with the network owner's key `owner`, the NUCLEO-H743ZI2 built with its own and
# the NUCLEO-F767ZI's public key, the F767 the reverse. `just punch-flash` then writes each.
punch-pair coordinator=coordinator owner=owner: hpc
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p punch-test/keys
    key=$(curl -sf "$(echo '{{ coordinator }}' | sed 's|^ws://|http://|')/key")
    devenv shell -- bash -euo pipefail -c '
        cargo build -q -p ecsn-host
        h743=$(target/debug/ecsn-host --key punch-test/keys/h743.key --show-key)
        f767=$(target/debug/ecsn-host --key punch-test/keys/f767.key --show-key)
        for board in h743 f767; do
            if [ $board = h743 ]; then partner=$f767; else partner=$h743; fi
            noise=$(target/debug/ecsn-host --key punch-test/keys/$board.key --show-noise-key)
            enrollment=$(target/hpc/bin/hpc enroll --owner {{ owner }} --network ecsn $noise)
            (cd punch-test && PUNCH_COORDINATOR={{ coordinator }} PUNCH_COORDINATOR_KEY='"$key"' \
                PUNCH_ENROLLMENT=$enrollment PUNCH_PARTNER=$partner \
                PUNCH_SECRET=$(cat keys/$board.key) \
                cargo build --release --no-default-features --features $board --target-dir target/$board)
        done
        echo "h743 $h743, f767 $f767, coordinator {{ coordinator }} ('"$key"')"'

# Writes the firmware `just punch-pair` built for `board` (h743 or f767) into it and starts it,
# without staying attached: the board runs as it will at a friend's, its log on the coordinator.
punch-flash board:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ board }}" in
        h743) chip=STM32H743ZITx ;;
        f767) chip=STM32F767ZITx ;;
        *) echo "unknown board {{ board }}: h743 or f767" >&2; exit 1 ;;
    esac
    elf=punch-test/target/{{ board }}/thumbv7em-none-eabihf/release/ecsn-punch-test
    devenv shell -- bash -c "probe-rs download --chip $chip $elf && probe-rs reset --chip $chip"

# Hole punching between two `ecsn-host` behind real Linux NATs in network namespaces, without root,
# through a coordinator of their own (`hpc serve`): `mode` two (a NAT each) or same (one NAT), for
# `seconds`.
punch-netns mode="two" seconds="35": hpc
    devenv shell -- bash -c 'cargo build -p ecsn-host && HPC=target/hpc/bin/hpc punch-test/netns-test.sh {{ mode }} {{ seconds }}'
