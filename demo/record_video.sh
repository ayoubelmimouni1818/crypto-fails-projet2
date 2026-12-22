#!/usr/bin/env bash
set -u

cd ~/crypto-fails
source .venv/bin/activate

# Petite fonction pour simuler la frappe + pause
run_step() {
    local title="$1"
    local cmd="$2"
    local wait_sec="$3"
    echo -e "\n\033[1;36m=== $title ===\033[0m"
    echo -n "$ "
    for (( i=0; i<${#cmd}; i++ )); do
        echo -n "${cmd:$i:1}"
        sleep 0.03
    done
    echo ""
    sleep 0.4
    eval "$cmd"
    sleep "$wait_sec"
}

show_image() {
    local title="$1"
    local path="$2"
    local wait_sec="$3"
    echo -e "\n\033[1;36m=== $title ===\033[0m"
    xdg-open "$path" >/dev/null 2>&1 &
    local pid=$!
    sleep "$wait_sec"
    kill "$pid" 2>/dev/null || true
    # Ferme aussi les visionneuses qui se détachent (ex: ristretto/eog/gwenview)
    pkill -f "$(basename "$path")" 2>/dev/null || true
}

clear
sleep 1

# 1. Architecture
run_step "1/6 - Architecture du projet" "ls -la" 5

# 2. Semaine 1 : Exploits
run_step "2/6 - Semaine 1 : Exploitation (C1..C4)" "python -m demo.exploit_demo all" 14

# 3. Semaine 1 : Image ECB
show_image "3/6 - Preuve visuelle C1 (AES-ECB)" "outputs/week1/c1_compare_ecb.png" 9

# 4. Semaine 2 : Verifications
run_step "4/6 - Semaine 2 : Verification des corrections (C1..C4)" 'export MASTER_KEY=$(python -c "import os; print(os.urandom(32).hex())") && python -m demo.verify_secure' 14

# 5. Semaine 2 : Image GCM
show_image "5/6 - Preuve visuelle C1 (AES-GCM)" "outputs/week2/c1_compare_gcm.png" 9

# 6. Diff
run_step "6/6 - Diff vulnerable.py vs secure.py" "head -n 45 outputs/week2/diff.txt" 10

echo -e "\n\033[1;32m========================================\033[0m"
echo -e "\033[1;32m  FIN DE LA DEMO — TU PEUX STOPPER !   \033[0m"
echo -e "\033[1;32m========================================\033[0m\n"
