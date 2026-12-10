#!/usr/bin/env bash
set -euo pipefail
# Независимый предел защищает тесты от зависания даже при ошибке в программе.
if [[ ${1:-} != --under-timeout ]]; then
    exec timeout --foreground 45s bash "${BASH_SOURCE[0]}" --under-timeout
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if [[ ! -x build/laba4 ]]; then
    echo 'Сначала соберите программу: ./build.sh' >&2
    exit 1
fi
mkdir -p build/logs
prefix="test_$$_${RANDOM}"
passed=0
sessions=()
declare -A active_pids=()

# Убираем только процессы и сессии, созданные этим запуском тестов.
cleanup() {
    local pid session
    for pid in "${!active_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${!active_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    for session in "${sessions[@]}"; do ./build/laba4 cleanup "$session" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "[FAIL] $*" >&2; exit 1; }
ok() { echo "[OK] $*"; passed=$((passed + 1)); }

wait_success() {
    local pid=$1 log=$2 code=0
    wait "$pid" || code=$?
    unset "active_pids[$pid]"
    if ((code != 0)); then
        cat "$log" >&2
        fail "Процесс PID=$pid завершился с кодом $code"
    fi
}

start_alice() {
    local session=$1 tag=$2 seconds=${3:-5} attempt
    local log="build/logs/${prefix}_${tag}_alice.log"
    sessions+=("$session")
    ./build/laba4 alice "$session" "$seconds" >"$log" 2>&1 &
    started_pid=$!
    active_pids[$started_pid]=1
    # Ждем фактической готовности общей памяти, а не случайную задержку.
    for ((attempt=0; attempt<100; ++attempt)); do
        if grep -q '^Waiting for Bob' "$log"; then return; fi
        if ! kill -0 "$started_pid" 2>/dev/null; then
            cat "$log" >&2
            fail "Alice не запустилась ($tag)"
        fi
        sleep 0.05
    done
    cat "$log" >&2
    fail "Alice не сообщила о готовности за 5 секунд ($tag)"
}

compare_keys() {
    local tag=$1 expected_alice=$2 expected_bob=$3
    local alice="build/logs/${prefix}_${tag}_alice.log"
    local bob="build/logs/${prefix}_${tag}_bob.log"
    local des_a des_b rij_a rij_b pid_a pid_b
    des_a=$(sed -n 's/^DES key (8 bytes, odd parity): //p' "$alice")
    des_b=$(sed -n 's/^DES key (8 bytes, odd parity): //p' "$bob")
    rij_a=$(sed -n 's/^Rijndael key (16 bytes): //p' "$alice")
    rij_b=$(sed -n 's/^Rijndael key (16 bytes): //p' "$bob")
    pid_a=$(sed -n 's/^Alice PID=\([0-9][0-9]*\),.*/\1/p' "$alice")
    pid_b=$(sed -n 's/^Bob PID=\([0-9][0-9]*\),.*/\1/p' "$bob")
    [[ $des_a =~ ^[0-9a-f]{16}$ && $des_a == "$des_b" ]] || fail "DES: длина или ключи различаются ($tag)"
    [[ $rij_a =~ ^[0-9a-f]{32}$ && $rij_a == "$rij_b" ]] || fail "Rijndael: длина или ключи различаются ($tag)"
    [[ $pid_a == "$expected_alice" && $pid_b == "$expected_bob" && $pid_a != "$pid_b" ]] || fail "Нужны два отдельных процесса ($tag)"
}

finish_exchange() {
    local session=$1 tag=$2 alice_pid=$3 bob_pid
    ./build/laba4 bob "$session" 5 >"build/logs/${prefix}_${tag}_bob.log" 2>&1 &
    bob_pid=$!
    active_pids[$bob_pid]=1
    wait_success "$bob_pid" "build/logs/${prefix}_${tag}_bob.log"
    wait_success "$alice_pid" "build/logs/${prefix}_${tag}_alice.log"
    compare_keys "$tag" "$alice_pid" "$bob_pid"
}

exchange() {
    local session=$1 tag=$2 alice_pid
    start_alice "$session" "$tag"
    alice_pid=$started_pid
    finish_exchange "$session" "$tag" "$alice_pid"
}

expect_failure() {
    local tag=$1 expected=$2
    shift 2
    local log="build/logs/${prefix}_${tag}.log"
    if ./build/laba4 "$@" >"$log" 2>&1; then fail "Ожидалась ошибка: $tag"; fi
    grep -q "$expected" "$log" || { cat "$log" >&2; fail "Непонятная ошибка: $tag"; }
}

# Обмен выполняется в двух процессах; повтор подтверждает удаление общей памяти.
session="${prefix}_repeat"
exchange "$session" first
ok 'Два процесса получили одинаковые DES/Rijndael ключи'
exchange "$session" repeated
ok 'Повторный обмен с тем же именем сессии'

# Две сессии работают одновременно и не подменяют общую память друг друга.
session_a="${prefix}_parallel_a"
session_b="${prefix}_parallel_b"
start_alice "$session_a" parallel_a
alice_a=$started_pid
start_alice "$session_b" parallel_b
alice_b=$started_pid
./build/laba4 bob "$session_a" 5 >"build/logs/${prefix}_parallel_a_bob.log" 2>&1 &
bob_a=$!
active_pids[$bob_a]=1
./build/laba4 bob "$session_b" 5 >"build/logs/${prefix}_parallel_b_bob.log" 2>&1 &
bob_b=$!
active_pids[$bob_b]=1
wait_success "$bob_a" "build/logs/${prefix}_parallel_a_bob.log"
wait_success "$alice_a" "build/logs/${prefix}_parallel_a_alice.log"
wait_success "$bob_b" "build/logs/${prefix}_parallel_b_bob.log"
wait_success "$alice_b" "build/logs/${prefix}_parallel_b_alice.log"
compare_keys parallel_a "$alice_a" "$bob_a"
compare_keys parallel_b "$alice_b" "$bob_b"
ok 'Два обмена в разных сессиях одновременно'

# Bob без Alice должен выдать понятную ошибку вместо аварийного завершения.
expect_failure no_alice 'IPC error:' bob "${prefix}_absent" 1
ok 'Bob без Alice возвращает ошибку IPC'

# При отсутствии Bob ожидание ограничено; затем имя сессии снова доступно.
session="${prefix}_timeout"
sessions+=("$session")
expect_failure timeout 'Timeout' alice "$session" 1
ok 'Alice без Bob завершает ожидание по тайм-ауту'
exchange "$session" after_timeout
ok 'После тайм-аута общая память очищена'

# Вторая Alice не удаляет данные первой; первый обмен успешно заканчивается.
session="${prefix}_duplicate"
start_alice "$session" duplicate
alice_pid=$started_pid
expect_failure second_alice 'IPC error:' alice "$session" 1
finish_exchange "$session" duplicate "$alice_pid"
ok 'Повторная Alice отклонена, первая сессия продолжает работать'

# Неверные аргументы завершаются ненулевым кодом с объяснением.
expect_failure n_zero 'Error:' roots 0
ok 'Отклонен n=0'
expect_failure n_text 'Error:' roots xxx
ok 'Отклонено нечисловое n'
expect_failure bad_session 'Session:' alice 'bad/session' 1
ok 'Отклонено недопустимое имя сессии'
expect_failure bad_timeout 'Timeout' alice "${prefix}_invalid" 0
ok 'Отклонен нулевой тайм-аут'

echo "Process tests passed: $passed; failed: 0"
echo "Логи: build/logs/${prefix}_*.log"
