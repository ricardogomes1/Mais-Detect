#!/bin/sh
# Mais Detect para Linux - cliente de análise (uma ferramenta Mais Dados)
#
# Gerado pelo Mais Detect Central já com o cliente, o endereço da Central e o token.
# Só LÊ esta máquina e a rede: não instala nada, não muda configuração, firewall ou serviço.
# Mostra o resultado aqui no terminal, envia para a Central e apaga os arquivos temporários.
#
#   sudo sh MaisDetect-<cliente>-analise-linux.sh
#   sudo sh MaisDetect-<cliente>-analise-linux.sh --faixas 10.0.0.0/24,10.0.1.0/24
#   sudo sh MaisDetect-<cliente>-analise-linux.sh --sem-rede          só esta máquina
#   sudo sh MaisDetect-<cliente>-analise-linux.sh --json /root/md.json   também guarda o resultado
#   Oracle Linux 7 (só tem Python 2.7): instala o python3 do repositório sozinho, só durante a
#   análise, e remove no fim (--sem-instalar-python desliga isso)
#
# Funciona em Oracle Linux, RHEL, AlmaLinux, Rocky, CentOS, Ubuntu, Debian, SUSE e outros
# com Python 3.6 ou mais novo (o Oracle Linux 8 e 9 já trazem; no 7 ele instala só durante a análise).

MD_CLIENTE='__MD_CLIENTE__'
MD_URL='__MD_URL__'
MD_TOKEN='__MD_TOKEN__'
MD_PIN='__MD_PIN__'

case "$MD_CLIENTE" in __MD_*) MD_CLIENTE='' ;; esac
case "$MD_URL" in __MD_*) MD_URL='' ;; esac
case "$MD_TOKEN" in __MD_*) MD_TOKEN='' ;; esac
case "$MD_PIN" in __MD_*) MD_PIN='' ;; esac

INSTALAR_PY=1
for a in "$@"; do [ "$a" = "--sem-instalar-python" ] && INSTALAR_PY=0; done
if [ "$(id -u)" != "0" ]; then
    if command -v sudo >/dev/null 2>&1; then
        echo "Pedindo permissão de administrador (sudo)..."
        exec sudo sh "$0" "$@"
    fi
    echo "Rode como root: sudo sh $0"
    exit 1
fi

# Python 3.6+: usa o do sistema (no Oracle Linux 8 fica em /usr/libexec/platform-python se o python3 não estiver instalado)
PY=''
for p in python3 python3.12 python3.11 python3.9 python3.8 python3.6 /usr/libexec/platform-python; do
    if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then
        PY="$p"
        break
    fi
done
# Sem Python 3 (ex.: Oracle Linux 7, que só traz o Python 2.7): instala o python3 do repositório oficial
# só durante a análise e remove no fim, deixando a máquina como estava.
TEMP_PY=''
if [ -z "$PY" ]; then
    GER=''
    for g in dnf yum apt-get zypper; do command -v $g >/dev/null 2>&1 && { GER=$g; break; }; done
    echo "Esta máquina não tem Python 3.6 ou mais novo (o Oracle Linux 7 só traz o Python 2.7)."
    if [ -z "$GER" ]; then
        echo "Instale o python3 e rode de novo."
        exit 1
    fi
    if [ "$INSTALAR_PY" = "0" ]; then
        echo "Nada foi feito (--sem-instalar-python). Instale antes: $GER install -y python3"
        exit 1
    fi
    TEMP_PY=$(mktemp /tmp/maisdetect-pkgs-XXXXXX)
    rpm -qa --qf '%{NAME}\n' 2>/dev/null | sort > "$TEMP_PY.antes"
    [ -s "$TEMP_PY.antes" ] || dpkg-query -W -f '${Package}\n' 2>/dev/null | sort > "$TEMP_PY.antes"
    echo "Instalando o python3 só durante a análise (é removido no fim)..."
    case "$GER" in
        apt-get) apt-get install -y -qq python3 >/dev/null 2>"$TEMP_PY.erro" ;;
        zypper) zypper -q -n install python3 >/dev/null 2>"$TEMP_PY.erro" ;;
        *) $GER -q -y install python3 >/dev/null 2>"$TEMP_PY.erro" ;;
    esac
    PY=python3
    if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then
        echo "Não consegui instalar o python3 (a máquina acessa o repositório do $GER?). Último erro:"
        grep -v '^\s*$' "$TEMP_PY.erro" | tail -2
        echo "Instale à mão ($GER install -y python3) e rode de novo."
        PY=''
    fi
fi

remover_python() {
    [ -n "$TEMP_PY" ] || return 0
    if command -v rpm >/dev/null 2>&1 && [ -s "$TEMP_PY.antes" ]; then
        rpm -qa --qf '%{NAME}\n' | sort > "$TEMP_PY.depois"
    else
        dpkg-query -W -f '${Package}\n' 2>/dev/null | sort > "$TEMP_PY.depois"
    fi
    NOVOS=$(comm -13 "$TEMP_PY.antes" "$TEMP_PY.depois" | tr '\n' ' ')
    if [ -n "$(echo $NOVOS)" ]; then
        echo "Removendo o python3 instalado para a análise ($NOVOS)..."
        case "$GER" in
            apt-get) apt-get remove -y -qq $NOVOS >/dev/null ;;
            zypper) zypper -q -n remove $NOVOS >/dev/null ;;
            *) $GER -q -y remove $NOVOS >/dev/null 2>&1 || rpm -e $NOVOS ;;
        esac
    fi
    rm -f "$TEMP_PY" "$TEMP_PY.antes" "$TEMP_PY.depois" "$TEMP_PY.erro"
    TEMP_PY=''
}
if [ -z "$PY" ]; then
    remover_python
    exit 1
fi

TMP=$(mktemp -d /tmp/maisdetect-XXXXXX) || { echo "Não consegui criar a pasta temporária."; exit 1; }
chmod 700 "$TMP"
trap 'rm -rf "$TMP"; remover_python' EXIT
trap 'exit 130' INT TERM

sed -n '/^__MD_PAYLOAD_INICIO__$/,/^__MD_PAYLOAD_FIM__$/p' "$0" | sed '1d;$d' > "$TMP/payload.b64"
if [ ! -s "$TMP/payload.b64" ]; then
    # Usado direto da pasta mais-detect-linux (sem o Central)
    DIR=$(cd "$(dirname "$0")" && pwd)
    if [ -f "$DIR/maisdetect.py" ]; then
        cp "$DIR/maisdetect.py" "$TMP/maisdetect.py"
    else
        echo "Arquivo incompleto: gere de novo pelo Mais Detect Central."
        exit 1
    fi
else
    "$PY" -c 'import base64,sys; open(sys.argv[2],"wb").write(base64.b64decode(open(sys.argv[1],"rb").read()))' "$TMP/payload.b64" "$TMP/maisdetect.py" \
        || { echo "Arquivo corrompido: gere de novo pelo Mais Detect Central."; exit 1; }
fi

mkdir -p "$TMP/etc" "$TMP/var"
# tira o --instalar-python (é só deste arquivo) antes de passar as opções para a análise
N=$#
while [ $N -gt 0 ]; do
    a="$1"; shift; N=$((N - 1))
    case "$a" in --instalar-python|--sem-instalar-python) ;; *) set -- "$@" "$a" ;; esac
done
MD_ETC="$TMP/etc" MD_VAR="$TMP/var" MD_ANALISE=1 MD_CLIENTE="$MD_CLIENTE" MD_URL="$MD_URL" MD_TOKEN="$MD_TOKEN" MD_PIN="$MD_PIN" \
    "$PY" "$TMP/maisdetect.py" analisar "$@"
COD=$?
remover_python
echo "Pronto. Nada ficou instalado nesta máquina."
exit $COD
