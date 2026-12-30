#!/bin/bash
set -e

src/flamenco/runtime/tests/run_ledger_backtest.sh -l genesis-vat-alpenglow-agave-v4.4-968b24ce -g -m 3000 -e 1360
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-legacy-vote-ixs -m 2000000 -e 126
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-deactivated-stake -m 2000000 -e 810
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-leader-credits -m 2000000 -e 3915
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-alpenclock-lamports -m 2000000 -e 280
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-update-parent-agave-v4.5-f2141025 -m 2000000 -e 300 -o FExvq8oXh3wk3n4vDzLQUFhYWzbyiyhrKSQDmNfucoBN
# src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-block-revenue-sharing-agave-v4.4-57a35916-pr15795 -m 2000000 -e 1400
src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-remove-inactive-stakes-agave-v4.4-6afe9919 -m 2000000 -e 1100
src/flamenco/runtime/tests/run_ledger_backtest.sh -l mainnet-481322000-481322240 -m 2000000 -e 481322240
src/flamenco/runtime/tests/run_ledger_backtest.sh -l increase-tx-v1-account-lock-limit-128-0373c8d0 -m 2000000 -e 3145
src/flamenco/runtime/tests/run_ledger_backtest.sh -l invoke-signed-v2-f38fae58 -m 2000000 -e 677
src/flamenco/runtime/tests/run_ledger_backtest.sh -l tx-v1-8k-size-limit-enabled-6f54b247 -m 2000000 -e 2117
src/flamenco/runtime/tests/run_ledger_backtest.sh -l enable-tx-v2-6f54b247 -m 2000000 -e 3165
# src/flamenco/runtime/tests/run_ledger_backtest.sh -l alpenglow-block-revenue-sharing-remove-inactive-stakes-agave-v4.4-57a35916-pr15795 -m 2000000 -e 1400
# src/flamenco/runtime/tests/run_ledger_backtest.sh -l raise-cpi-nesting-limit-to-8-121e1be0 -g -m 3000 -e 340
