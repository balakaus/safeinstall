#!/bin/bash
# Instala o SafeInstall. Uso: sudo ./install.sh
# Pode ser repetido: serve também para atualizar o programa ou mudar a chave.
set -euo pipefail

SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
COMMAND=/usr/local/bin/safe-install
CONFIG=/etc/safeinstall
KEY_FILE=$CONFIG/vt_api_key

if [[ $EUID -ne 0 ]]; then
    echo "Execute com sudo: sudo ./install.sh" >&2
    exit 1
fi

# Conta que chamou o sudo; vazia se a sessão for mesmo de root
account=${SUDO_USER:-}
[[ $account == root ]] && account=

# As operações na pasta pessoal são feitas com a conta do utilizador, não como root
as_user() { sudo -H -u "$account" -- sh -c "$1"; }

echo "1/4 Dependências"
missing=()
for package in python3 python3-requests clamav gpg less; do
    dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'ok installed' \
        || missing+=("$package")
done
if ((${#missing[@]})); then
    apt-get update
    apt-get install -y "${missing[@]}"
else
    echo "    já instaladas"
fi

echo "2/4 Programa"
install -m 755 "$SOURCE/safe_install.py" "$COMMAND"
echo "    $COMMAND"

echo "3/4 Pastas de configuração"
install -d -m 755 "$CONFIG" "$CONFIG/trusted-keys"
echo "    $CONFIG"
if [[ -n $account ]]; then
    as_user 'umask 077; mkdir -p ~/.config/safeinstall/trusted-keys'
    echo "    ~$account/.config/safeinstall"
fi

echo "4/4 Chave do VirusTotal"

# Mostra o estado da consulta. A chave vai pelo ambiente, para não aparecer no ps.
test_key() {
    VT_API_KEY=$1 /usr/bin/python3 -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
import safe_install
result = safe_install.check_virustotal("0" * 64)
print(result.warning if result.status == "Error" else "ok")' "$SOURCE"
}

save_key() {
    install -m 600 /dev/null "$KEY_FILE"
    printf '%s\n' "$1" > "$KEY_FILE"
    if [[ -n $account ]]; then
        printf '%s\n' "$1" | as_user 'umask 077; f=~/.config/safeinstall/vt_api_key
            rm -f "$f"; cat > "$f"'
    fi
}

current=
if [[ -s $KEY_FILE ]]; then
    current=$(<"$KEY_FILE")
elif [[ -n $account ]]; then
    current=$(as_user 'cat ~/.config/safeinstall/vt_api_key 2>/dev/null || true')
fi

if [[ -n $current ]]; then
    prompt="    Já existe uma chave. Cole uma nova ou prima Enter para a manter: "
else
    echo "    Obtenha uma em https://www.virustotal.com (perfil > API key)."
    prompt="    Cole a chave (não aparece no ecrã) ou prima Enter para saltar: "
fi

while true; do
    key=
    if [[ -t 0 ]]; then
        read -rsp "$prompt" key || true
        echo
    fi
    key=${key//[[:space:]]/}
    key=${key:-$current}
    if [[ -z $key ]]; then
        echo "    Sem chave: o VirusTotal não será consultado. Repita este script para a adicionar."
        break
    fi
    result=$(test_key "$key") || result="Não foi possível testar a chave."
    if [[ $result == *"rejected the API key"* ]]; then
        echo "    O VirusTotal rejeitou esta chave; não foi guardada."
        [[ -t 0 ]] || break
        current=
        prompt="    Cole outra chave ou prima Enter para saltar: "
        continue
    fi
    save_key "$key"
    if [[ $result == ok ]]; then
        echo "    Chave testada e guardada."
    else
        echo "    Chave guardada, mas não confirmada: $result"
    fi
    break
done

if ! compgen -G '/var/lib/clamav/main.c[lv]d' >/dev/null; then
    echo
    echo "Aviso: o ClamAV ainda está sem a base de dados principal. O serviço"
    echo "clamav-freshclam descarrega-a em segundo plano; aguarde uns minutos."
fi

echo
echo "Pronto. Experimente: safe-install --check-only https://site.com/install.sh"
