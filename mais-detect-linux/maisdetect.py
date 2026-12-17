#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mais Detect para Linux - uma ferramenta Mais Dados.

Monitor contínuo de vulnerabilidades e proteção da máquina, com o mesmo formato de dados do
Mais Detect para Windows (o Mais Detect Central mostra as duas no mesmo painel).

Só usa a biblioteca padrão do Python 3.6+ (nada para instalar com pip).

Uso (como root):
    maisdetect.py servico                 roda o monitor (é o que o systemd chama)
    maisdetect.py verificar               faz uma verificação completa agora e mostra o resumo
    maisdetect.py configurar --cliente "Nome" [--url https://central... --token md_...]
    maisdetect.py enviar                  envia o estado para o Central agora
    maisdetect.py status                  mostra se o monitor e a proteção estão ativos
    maisdetect.py remover-protecao        tira as regras de firewall do Mais Detect (emergência)

Painel: http://localhost:8787 (só nesta máquina; de outro PC use: ssh -L 8787:localhost:8787 usuario@servidor)
"""

import ctypes
import ctypes.util
import hashlib
import ipaddress
import json
import math
import os
import platform
import pwd
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

VERSAO = '1.2.0'
AGENTE = VERSAO + '-linux'

DIR_ETC = os.environ.get('MD_ETC', '/etc/maisdetect')
DIR_VAR = os.environ.get('MD_VAR', '/var/lib/maisdetect')
ARQ_CONFIG = os.path.join(DIR_ETC, 'config.json')
ARQ_ALERTAS = os.path.join(DIR_ETC, 'alertas.json')
ARQ_ESTADO = os.path.join(DIR_VAR, 'estado.json')
ARQ_HIST = os.path.join(DIR_VAR, 'historico.json')
ARQ_EVENTOS = os.path.join(DIR_VAR, 'eventos.json')
ARQ_JOURNAL = os.path.join(DIR_VAR, 'journal.json')
ARQ_ALERTAS_PROT = os.path.join(DIR_VAR, 'protect-alertas.jsonl')
ARQ_SENTINELA = os.path.join(DIR_VAR, 'sentinela.json')
ARQ_ENVIO = os.path.join(DIR_VAR, 'central-envio-estado.json')
ARQ_LISTAS = os.path.join(DIR_VAR, 'listas.json')
ARQ_LOG = os.path.join(DIR_VAR, 'maisdetect.log')
TABELA_NFT = 'maisdetect'

CONFIG_PADRAO = {
    'Cliente': '',
    'Intervalo': 5,
    'IntervaloCompleto': 15,
    'Porta': 8787,
    'Central': {'Url': '', 'Token': '', 'Pin': ''},
    'ProtecaoAutomatica': True,
    'Protecao': {
        'BloqueiosAtivos': True,
        'RedesLiberadas': [],
        'ForcaBruta': {'Ativo': True, 'Limite': 5, 'JanelaMinutos': 10, 'RajadaFalhas': 2, 'RajadaSegundos': 3, 'BloqueioHoras': 24},
        'Listas': {'Spamhaus': True, 'UrlPropria': ''},
        'Mineracao': {'Ativo': True, 'SuspenderProcesso': True, 'BloquearPool': True, 'CpuLimite': 70, 'CpuMinutos': 10, 'ProcessosPermitidos': []},
        'Ransomware': {'Ativo': True, 'Pastas': ['/home', '/srv', '/var/www', '/root'], 'CifragemLimite': 6, 'CifragemSegundos': 60, 'SuspenderProcesso': True, 'Iscas': True},
    },
}

ALERTAS_PADRAO = {
    'Ativo': False, 'SilencioMinutos': 60,
    'Tipos': {'ForcaBruta': True, 'Administrador': True, 'Ransomware': True, 'Mineracao': True, 'Criticos': True, 'Alertas': False},
    'Email': {'Ativo': False, 'Servidor': '', 'Porta': 587, 'Ssl': True, 'Usuario': '', 'Senha': '', 'De': '', 'Para': ''},
    'Telegram': {'Ativo': False, 'Token': '', 'ChatId': ''},
    'WhatsApp': {'Ativo': False, 'Modo': 'callmebot', 'Telefone': '', 'ApiKey': '', 'Url': ''},
}
CAMPOS_SECRETOS = [('Email', 'Senha'), ('Telegram', 'Token'), ('WhatsApp', 'ApiKey'), ('WhatsApp', 'Url')]

TRAVA = threading.RLock()
ANALISE = os.environ.get('MD_ANALISE') == '1'   # cliente de análise: só lê, não altera nada


# ---------------------------------------------------------------------------
# Utilitários
# ---------------------------------------------------------------------------

def agora():
    return datetime.now()


def iso(d=None):
    return (d or agora()).strftime('%Y-%m-%dT%H:%M:%S')


def iso_utc(d=None):
    d = d or datetime.now(timezone.utc)
    return d.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def ler_data(txt):
    if not txt:
        return None
    for fmt in ('%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%d %H:%M:%S'):
        try:
            return datetime.strptime(str(txt)[:19 if 'Z' not in fmt else 20], fmt)
        except ValueError:
            continue
    return None


def log(msg):
    linha = '%s %s' % (agora().strftime('%Y-%m-%d %H:%M:%S'), msg)
    try:
        if os.path.exists(ARQ_LOG) and os.path.getsize(ARQ_LOG) > 2 * 1024 * 1024:
            os.replace(ARQ_LOG, ARQ_LOG + '.1')
        with open(ARQ_LOG, 'a', encoding='utf-8') as f:
            f.write(linha + '\n')
    except OSError:
        pass
    if sys.stdout and sys.stdout.isatty():
        print(linha)


def ler_json(arq, padrao=None):
    try:
        with open(arq, 'r', encoding='utf-8-sig') as f:
            return json.load(f)
    except (OSError, ValueError):
        return padrao


def gravar_json(arq, obj, modo=0o640):
    tmp = arq + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, modo)
    os.replace(tmp, arq)


def mesclar(base, novo):
    """Copia de novo para base só as chaves que a base conhece (recursivo)."""
    if not isinstance(novo, dict):
        return base
    for k, v in base.items():
        if k not in novo:
            continue
        if isinstance(v, dict) and isinstance(novo[k], dict):
            mesclar(v, novo[k])
        else:
            base[k] = novo[k]
    return base


def copia(o):
    return json.loads(json.dumps(o))


def cmd(args, timeout=60, entrada=None):
    """Roda um comando e devolve (código, saída). Nunca lança erro: comando ausente = (127, '')."""
    env = dict(os.environ)
    env['LC_ALL'] = 'C'
    env['LANG'] = 'C'
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           input=entrada.encode('utf-8') if entrada is not None else None, env=env)
        return p.returncode, p.stdout.decode('utf-8', 'replace')
    except FileNotFoundError:
        return 127, ''
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError as e:
        return 126, str(e)


def existe(prog):
    return shutil.which(prog) is not None


def ler_arquivo(arq, padrao=''):
    try:
        with open(arq, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return padrao


def eh_root():
    return os.geteuid() == 0


def novo_id():
    return uuid.uuid4().hex[:12]


def ip_valido(txt):
    try:
        return ipaddress.ip_address(str(txt).strip())
    except ValueError:
        return None


def rede_valida(txt):
    try:
        return ipaddress.ip_network(str(txt).strip(), strict=False)
    except ValueError:
        return None


def ips_locais():
    ips = set(['127.0.0.1', '::1'])
    c, s = cmd(['ip', '-o', 'addr', 'show'], 10)
    if c == 0:
        for m in re.finditer(r'\binet6?\s+([0-9a-fA-F:.]+)/', s):
            ips.add(m.group(1))
    else:
        try:
            ips.add(socket.gethostbyname(socket.gethostname()))
        except OSError:
            pass
    return ips


# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------

def carregar_config():
    cfg = copia(CONFIG_PADRAO)
    lido = ler_json(ARQ_CONFIG, {})
    mesclar(cfg, lido or {})
    if not cfg['Cliente']:
        cfg['Cliente'] = 'SemCliente'
    return cfg


def salvar_config(cfg):
    os.makedirs(DIR_ETC, exist_ok=True)
    os.chmod(DIR_ETC, 0o700)
    gravar_json(ARQ_CONFIG, cfg, 0o600)


def carregar_alertas():
    a = copia(ALERTAS_PADRAO)
    mesclar(a, ler_json(ARQ_ALERTAS, {}) or {})
    return a


def salvar_alertas(a):
    os.makedirs(DIR_ETC, exist_ok=True)
    gravar_json(ARQ_ALERTAS, a, 0o600)


# ---------------------------------------------------------------------------
# Diário de ações (tudo reversível)
# ---------------------------------------------------------------------------

def journal():
    j = ler_json(ARQ_JOURNAL, [])
    return j if isinstance(j, list) else []


def gravar_journal(j):
    limite = agora() - timedelta(days=30)
    manter = []
    for a in j:
        if a.get('Status') != 'Ativa':
            d = ler_data(a.get('DesfeitaEm') or a.get('CriadoEm'))
            if d and d < limite:
                continue
        manter.append(a)
    gravar_json(ARQ_JOURNAL, manter, 0o600)


def nova_acao(tipo, alvo, motivo, dados=None, horas=0):
    a = {'Id': novo_id(), 'Tipo': tipo, 'Alvo': alvo, 'Motivo': motivo, 'CriadoEm': iso(), 'ExpiraEm': '',
         'Status': 'Ativa', 'Dados': dados or {}}
    if horas and horas > 0:
        a['ExpiraEm'] = iso(agora() + timedelta(hours=horas))
    with TRAVA:
        j = journal()
        j.append(a)
        gravar_journal(j)
    return a


def marcar_desfeita(ident, status='Desfeita'):
    with TRAVA:
        j = journal()
        for a in j:
            if a['Id'] == ident and a['Status'] == 'Ativa':
                a['Status'] = status
                a['DesfeitaEm'] = iso()
        gravar_journal(j)


def acoes_ativas(tipo=None):
    return [a for a in journal() if a.get('Status') == 'Ativa' and (tipo is None or a.get('Tipo') == tipo)]


# ---------------------------------------------------------------------------
# Alertas da proteção (protect-alertas.jsonl) + envio por e-mail/Telegram/WhatsApp
# ---------------------------------------------------------------------------

_ultimo_envio = {}


def alerta_protecao(tipo, gravidade, mensagem, chave=None):
    a = {'Id': novo_id(), 'Quando': iso_utc(), 'Tipo': tipo, 'Gravidade': gravidade, 'Mensagem': mensagem}
    try:
        with TRAVA:
            if os.path.exists(ARQ_ALERTAS_PROT) and os.path.getsize(ARQ_ALERTAS_PROT) > 2 * 1024 * 1024:
                linhas = ler_arquivo(ARQ_ALERTAS_PROT).splitlines()[-2000:]
                with open(ARQ_ALERTAS_PROT, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(linhas) + '\n')
            with open(ARQ_ALERTAS_PROT, 'a', encoding='utf-8') as f:
                f.write(json.dumps(a, ensure_ascii=False) + '\n')
    except OSError:
        pass
    log('[%s] %s: %s' % (gravidade, tipo, mensagem))
    EVENTOS.novo(gravidade if gravidade in ('Critico', 'Alerta') else 'Info', tipo, mensagem)
    enviar_alerta(tipo, '%s - %s' % (tipo_legivel(tipo), mensagem), chave or (tipo + mensagem[:60]))
    return a


def tipo_legivel(t):
    return {'ForcaBruta': 'Força bruta', 'Ransomware': 'Ransomware', 'Mineracao': 'Mineração',
            'Administrador': 'Administrador', 'Criticos': 'Crítico'}.get(t, t)


def enviar_alerta(tipo, texto, chave, forcar=False):
    cfg = carregar_alertas()
    if not forcar:
        if not cfg.get('Ativo') or not cfg['Tipos'].get(tipo, False):
            return []
        silencio = int(cfg.get('SilencioMinutos') or 60)
        ult = _ultimo_envio.get(chave)
        if ult and time.time() - ult < silencio * 60:
            return []
        _ultimo_envio[chave] = time.time()
    maquina = socket.gethostname()
    cliente = carregar_config().get('Cliente', '')
    msg = '[Mais Detect] %s / %s\n%s' % (cliente, maquina, texto)
    resultados = []
    t = threading.Thread(target=_enviar_canais, args=(cfg, msg, resultados), daemon=True)
    t.start()
    if forcar:
        t.join(40)
    return resultados


def _enviar_canais(cfg, msg, resultados):
    if cfg['Email'].get('Ativo'):
        try:
            import smtplib
            from email.mime.text import MIMEText
            e = cfg['Email']
            m = MIMEText(msg, 'plain', 'utf-8')
            m['Subject'] = msg.split('\n')[0]
            m['From'] = e['De'] or e['Usuario']
            m['To'] = e['Para']
            porta = int(e.get('Porta') or 587)
            if porta == 465:
                s = smtplib.SMTP_SSL(e['Servidor'], porta, timeout=30, context=ssl.create_default_context())
            else:
                s = smtplib.SMTP(e['Servidor'], porta, timeout=30)
                if e.get('Ssl', True):
                    s.starttls(context=ssl.create_default_context())
            if e.get('Usuario'):
                s.login(e['Usuario'], e['Senha'])
            s.sendmail(m['From'], [x.strip() for x in re.split(r'[;,]', e['Para']) if x.strip()], m.as_string())
            s.quit()
            resultados.append({'Canal': 'E-mail', 'Ok': True, 'Mensagem': 'Enviado'})
        except Exception as ex:
            resultados.append({'Canal': 'E-mail', 'Ok': False, 'Mensagem': str(ex)})
    if cfg['Telegram'].get('Ativo'):
        try:
            t = cfg['Telegram']
            dados = urllib.parse.urlencode({'chat_id': t['ChatId'], 'text': msg}).encode()
            urllib.request.urlopen('https://api.telegram.org/bot%s/sendMessage' % t['Token'], dados, timeout=30).read()
            resultados.append({'Canal': 'Telegram', 'Ok': True, 'Mensagem': 'Enviado'})
        except Exception as ex:
            resultados.append({'Canal': 'Telegram', 'Ok': False, 'Mensagem': str(ex).replace(cfg['Telegram'].get('Token') or '#', '***')})
    if cfg['WhatsApp'].get('Ativo'):
        try:
            w = cfg['WhatsApp']
            if w.get('Modo') == 'webhook':
                corpo = json.dumps({'texto': msg, 'telefone': w.get('Telefone', '')}).encode()
                req = urllib.request.Request(w['Url'], corpo, {'Content-Type': 'application/json'})
                urllib.request.urlopen(req, timeout=30).read()
            else:
                q = urllib.parse.urlencode({'phone': w['Telefone'], 'text': msg, 'apikey': w['ApiKey']})
                urllib.request.urlopen('https://api.callmebot.com/whatsapp.php?' + q, timeout=30).read()
            resultados.append({'Canal': 'WhatsApp', 'Ok': True, 'Mensagem': 'Enviado'})
        except Exception as ex:
            resultados.append({'Canal': 'WhatsApp', 'Ok': False, 'Mensagem': str(ex)})


# ---------------------------------------------------------------------------
# Eventos (linha do tempo do painel)
# ---------------------------------------------------------------------------

class Eventos(object):
    def __init__(self):
        self.lista = []
        self.carregado = False

    def carregar(self):
        if not self.carregado:
            self.lista = ler_json(ARQ_EVENTOS, []) or []
            self.carregado = True

    def novo(self, status, tipo, mensagem):
        with TRAVA:
            self.carregar()
            self.lista.append({'Data': iso(), 'Status': status, 'Tipo': tipo, 'Mensagem': mensagem})
            self.lista = self.lista[-500:]
            try:
                gravar_json(ARQ_EVENTOS, self.lista)
            except OSError:
                pass


EVENTOS = Eventos()


# ---------------------------------------------------------------------------
# Firewall: nftables (preferido) ou iptables. Tudo numa tabela/cadeia própria do Mais Detect,
# reconstruída por inteiro a cada mudança (atômico no nftables).
# ---------------------------------------------------------------------------

class Firewall(object):
    def __init__(self):
        self.motor = None
        self.erro = ''
        self.ultimo = 0
        self.pendente = False

    def detectar(self):
        if self.motor:
            return self.motor
        if existe('nft'):
            c, s = cmd(['nft', 'list', 'tables'], 15)
            if c == 0:
                self.motor = 'nftables'
                return self.motor
            self.erro = s.strip()[:200]
        if existe('iptables'):
            c, s = cmd(['iptables', '-w', '-L', 'INPUT', '-n'], 15)
            if c == 0:
                self.motor = 'iptables'
                return self.motor
            self.erro = s.strip()[:200]
        self.motor = ''
        return self.motor

    def desejado(self, cfg):
        """Monta o que deve estar no firewall a partir da configuração e do diário."""
        p = cfg['Protecao']
        lib4, lib6 = [], []
        for r in p.get('RedesLiberadas') or []:
            n = rede_valida(r)
            if n:
                (lib4 if n.version == 4 else lib6).append(str(n))
        b4, b6, pool4, pool6, portas = set(), set(), set(), set(), []
        if p.get('BloqueiosAtivos', True):
            for a in acoes_ativas():
                t = a.get('Tipo')
                if t == 'BloqueioIP' or t == 'BloqueioPool':
                    n = rede_valida(a.get('Alvo'))
                    if not n:
                        continue
                    if t == 'BloqueioIP':
                        (b4 if n.version == 4 else b6).add(str(n))
                    else:
                        (pool4 if n.version == 4 else pool6).add(str(n))
        for a in acoes_ativas('BloqueioPorta'):
            d = a.get('Dados') or {}
            try:
                portas.append((d.get('Protocolo', 'tcp'), int(d.get('Porta'))))
            except (TypeError, ValueError):
                pass
        l4, l6 = [], []
        if p.get('BloqueiosAtivos', True):
            listas = ler_json(ARQ_LISTAS, {}) or {}
            for nome, info in listas.items():
                for r in info.get('Redes', []):
                    n = rede_valida(r)
                    if n:
                        (l4 if n.version == 4 else l6).append(str(n))
        # Nunca bloquear as redes liberadas nem a própria máquina
        protegidos = [ipaddress.ip_network(x) for x in lib4 + lib6]
        for ip in ips_locais():
            try:
                protegidos.append(ipaddress.ip_network(ip))
            except ValueError:
                pass

        def filtra(conj):
            res = []
            for r in conj:
                n = ipaddress.ip_network(r)
                if any(n.version == q.version and (n.overlaps(q)) for q in protegidos):
                    continue
                res.append(r)
            return res
        return {'lib4': lib4, 'lib6': lib6, 'b4': filtra(b4), 'b6': filtra(b6), 'l4': colapsar(filtra(l4)),
                'l6': colapsar(filtra(l6)), 'pool4': filtra(pool4), 'pool6': filtra(pool6), 'portas': portas}

    def aplicar(self, cfg, forcar=False):
        """Aplica no máximo a cada 10 s (rajadas de bloqueio viram uma atualização só)."""
        with TRAVA:
            if not forcar and time.time() - self.ultimo < 10:
                self.pendente = True
                return True
            self.ultimo = time.time()
            self.pendente = False
            m = self.detectar()
            if not m:
                self.erro = 'Nem nftables nem iptables disponíveis nesta máquina.'
                return False
            d = self.desejado(cfg)
            try:
                ok = self._nft(d) if m == 'nftables' else self._ipt(d)
            except Exception as ex:
                self.erro = str(ex)
                ok = False
            if ok:
                self.erro = ''
            else:
                log('[Erro] Firewall (%s): %s' % (m, self.erro))
            return ok

    def _nft(self, d):
        def elem(lista):
            return ('elements = { %s }' % ', '.join(lista)) if lista else ''
        portas = ''
        for proto, porta in d['portas']:
            portas += '    %s dport %d drop comment "MaisDetect porta"\n' % ('udp' if proto == 'udp' else 'tcp', porta)
        txt = """table inet %(t)s
delete table inet %(t)s
table inet %(t)s {
  set libera4 { type ipv4_addr; flags interval; %(lib4)s }
  set libera6 { type ipv6_addr; flags interval; %(lib6)s }
  set bloqueio4 { type ipv4_addr; flags interval; %(b4)s }
  set bloqueio6 { type ipv6_addr; flags interval; %(b6)s }
  set lista4 { type ipv4_addr; flags interval; %(l4)s }
  set lista6 { type ipv6_addr; flags interval; %(l6)s }
  set pool4 { type ipv4_addr; flags interval; %(p4)s }
  set pool6 { type ipv6_addr; flags interval; %(p6)s }
  chain entrada {
    type filter hook input priority -5; policy accept;
    iif "lo" accept
    ip saddr @libera4 accept
    ip6 saddr @libera6 accept
    ip saddr @bloqueio4 drop
    ip6 saddr @bloqueio6 drop
    ip saddr @lista4 drop
    ip6 saddr @lista6 drop
%(portas)s  }
  chain saida {
    type filter hook output priority -5; policy accept;
    ip daddr @pool4 drop
    ip6 daddr @pool6 drop
  }
}
""" % {'t': TABELA_NFT, 'lib4': elem(d['lib4']), 'lib6': elem(d['lib6']), 'b4': elem(d['b4']), 'b6': elem(d['b6']),
       'l4': elem(d['l4']), 'l6': elem(d['l6']), 'p4': elem(d['pool4']), 'p6': elem(d['pool6']), 'portas': portas}
        c, s = cmd(['nft', '-f', '-'], 60, txt)
        if c != 0:
            self.erro = s.strip()[:400]
        return c == 0

    def _ipt(self, d):
        ok = True
        for prog, lib, b, l, pool, ver in (('iptables', d['lib4'], d['b4'], d['l4'], d['pool4'], 4),
                                           ('ip6tables', d['lib6'], d['b6'], d['l6'], d['pool6'], 6)):
            if not existe(prog):
                continue
            linhas = ['*filter', ':MAISDETECT - [0:0]', ':MAISDETECT-SAIDA - [0:0]', '-F MAISDETECT', '-F MAISDETECT-SAIDA',
                      '-A MAISDETECT -i lo -j RETURN']
            for r in lib:
                linhas.append('-A MAISDETECT -s %s -j RETURN' % r)
            for r in list(b) + list(l):
                linhas.append('-A MAISDETECT -s %s -j DROP' % r)
            for proto, porta in d['portas']:
                linhas.append('-A MAISDETECT -p %s --dport %d -j DROP' % ('udp' if proto == 'udp' else 'tcp', porta))
            for r in pool:
                linhas.append('-A MAISDETECT-SAIDA -d %s -j DROP' % r)
            linhas.append('COMMIT')
            c, s = cmd([prog + '-restore', '-w', '--noflush'], 60, '\n'.join(linhas) + '\n')
            if c != 0:
                c, s = cmd([prog + '-restore', '--noflush'], 60, '\n'.join(linhas) + '\n')
            if c != 0:
                self.erro = s.strip()[:400]
                ok = False
                continue
            for cadeia, alvo in (('INPUT', 'MAISDETECT'), ('OUTPUT', 'MAISDETECT-SAIDA')):
                if cmd([prog, '-w', '-C', cadeia, '-j', alvo], 15)[0] != 0:
                    cmd([prog, '-w', '-I', cadeia, '1', '-j', alvo], 15)
        return ok

    def remover(self):
        m = self.detectar()
        if m == 'nftables':
            cmd(['nft', 'delete', 'table', 'inet', TABELA_NFT], 15)
        for prog in ('iptables', 'ip6tables'):
            if not existe(prog):
                continue
            for cadeia, alvo in (('INPUT', 'MAISDETECT'), ('OUTPUT', 'MAISDETECT-SAIDA')):
                while cmd([prog, '-w', '-D', cadeia, '-j', alvo], 15)[0] == 0:
                    pass
                cmd([prog, '-w', '-F', alvo], 15)
                cmd([prog, '-w', '-X', alvo], 15)

    def ativo(self):
        m = self.detectar()
        if m == 'nftables':
            return cmd(['nft', 'list', 'table', 'inet', TABELA_NFT], 15)[0] == 0
        if m == 'iptables':
            return cmd(['iptables', '-w', '-C', 'INPUT', '-j', 'MAISDETECT'], 15)[0] == 0
        return False


def colapsar(redes):
    try:
        objs = [ipaddress.ip_network(r) for r in redes]
        return [str(n) for n in ipaddress.collapse_addresses(objs)]
    except (ValueError, TypeError):
        return list(redes)


FIREWALL = Firewall()


def bloquear_ip(ip, motivo, horas=24, automatico=True, ignorar_liberadas=False):
    cfg = carregar_config()
    n = rede_valida(ip)
    if not n:
        return None, 'IP inválido.'
    if not ignorar_liberadas:
        for r in cfg['Protecao'].get('RedesLiberadas') or []:
            q = rede_valida(r)
            if q and q.version == n.version and n.overlaps(q):
                return None, 'IP está numa rede liberada.'
    if str(n.network_address) in ips_locais():
        return None, 'É um IP desta máquina.'
    for a in acoes_ativas('BloqueioIP'):
        if a['Alvo'] == str(n) or a['Alvo'] == str(n.network_address):
            return a, 'Já bloqueado.'
    alvo = str(n.network_address) if n.num_addresses == 1 else str(n)
    a = nova_acao('BloqueioIP', alvo, ('[auto] ' if automatico else '') + motivo, {}, horas)
    FIREWALL.aplicar(cfg)
    return a, 'Bloqueado.'


def desfazer(ident):
    j = journal()
    alvo = None
    for a in j:
        if a['Id'] == ident and a['Status'] == 'Ativa':
            alvo = a
    if not alvo:
        return False, 'Ação não encontrada ou já desfeita.'
    t = alvo['Tipo']
    try:
        if t == 'Reforco':
            ok, msg = desfazer_reforco(alvo)
            if not ok:
                return False, msg
        elif t == 'ProcessoSuspenso':
            try:
                os.kill(int(alvo['Dados'].get('Pid')), signal.SIGCONT)
            except (OSError, ValueError, TypeError):
                pass
    except Exception as ex:
        return False, str(ex)
    marcar_desfeita(ident)
    if t in ('BloqueioIP', 'BloqueioPool', 'BloqueioPorta'):
        FIREWALL.aplicar(carregar_config(), True)
    return True, 'Desfeito.'


def expirar_bloqueios():
    mudou = False
    for a in acoes_ativas():
        if a.get('ExpiraEm'):
            d = ler_data(a['ExpiraEm'])
            if d and d < agora():
                marcar_desfeita(a['Id'], 'Expirada')
                mudou = True
    return mudou


# ---------------------------------------------------------------------------
# Listas de IPs atacantes (Spamhaus DROP + URL própria)
# ---------------------------------------------------------------------------

LISTAS_FONTES = {
    'Spamhaus DROP v4': 'https://www.spamhaus.org/drop/drop_v4.json',
    'Spamhaus DROP v6': 'https://www.spamhaus.org/drop/drop_v6.json',
}


def baixar_lista(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'MaisDetect/' + VERSAO})
    dados = urllib.request.urlopen(req, timeout=60).read(8 * 1024 * 1024).decode('utf-8', 'replace')
    redes = []
    for linha in dados.splitlines():
        linha = linha.strip()
        if not linha or linha[0] in '#;':
            continue
        if linha.startswith('{'):
            try:
                o = json.loads(linha)
                if 'cidr' in o:
                    linha = o['cidr']
                else:
                    continue
            except ValueError:
                continue
        tok = re.split(r'[\s;,]+', linha)[0]
        n = rede_valida(tok)
        if n and n.prefixlen >= (8 if n.version == 4 else 19):
            redes.append(str(n))
    return redes


def atualizar_listas(cfg, forcar=False):
    p = cfg['Protecao']['Listas']
    atual = ler_json(ARQ_LISTAS, {}) or {}
    fontes = {}
    if p.get('Spamhaus'):
        fontes.update(LISTAS_FONTES)
    if p.get('UrlPropria'):
        fontes['Lista própria'] = p['UrlPropria']
    novo = {}
    mudou = False
    for nome, url in fontes.items():
        ant = atual.get(nome)
        if ant and ant.get('Url') == url and not forcar:
            d = ler_data(ant.get('Atualizado'))
            if d and agora() - d < timedelta(hours=23):
                novo[nome] = ant
                continue
        try:
            redes = baixar_lista(url)
            novo[nome] = {'Url': url, 'Atualizado': iso(), 'Redes': redes, 'Erro': ''}
            mudou = True
            log('Lista %s: %d redes' % (nome, len(redes)))
        except Exception as ex:
            if ant:
                ant['Erro'] = str(ex)
                novo[nome] = ant
            else:
                novo[nome] = {'Url': url, 'Atualizado': '', 'Redes': [], 'Erro': str(ex)}
            log('[Aviso] Lista %s: %s' % (nome, ex))
    if set(novo.keys()) != set(atual.keys()):
        mudou = True
    gravar_json(ARQ_LISTAS, novo)
    return mudou


# ---------------------------------------------------------------------------
# Rede: portas abertas e conexões (lidas do /proc, sem depender de ss/netstat)
# ---------------------------------------------------------------------------

def _hex_ip(h):
    if len(h) == 8:
        return socket.inet_ntop(socket.AF_INET, struct.pack('<I', int(h, 16)))
    b = bytes.fromhex(h)
    b = b''.join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, b)


def mapa_inodes():
    m = {}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            for fd in os.listdir('/proc/%s/fd' % pid):
                try:
                    l = os.readlink('/proc/%s/fd/%s' % (pid, fd))
                except OSError:
                    continue
                if l.startswith('socket:['):
                    m[l[8:-1]] = int(pid)
        except OSError:
            continue
    return m


def nome_processo(pid):
    try:
        return ler_arquivo('/proc/%d/comm' % pid).strip()
    except Exception:
        return ''


def linha_comando(pid):
    try:
        with open('/proc/%d/cmdline' % pid, 'rb') as f:
            return f.read().replace(b'\0', b' ').decode('utf-8', 'replace').strip()
    except OSError:
        return ''


def sockets(estado_tcp=None):
    """Lista de sockets: (proto, ip_local, porta_local, ip_remoto, porta_remota, estado, inode)."""
    res = []
    for proto, arq in (('tcp', '/proc/net/tcp'), ('tcp', '/proc/net/tcp6'), ('udp', '/proc/net/udp'), ('udp', '/proc/net/udp6')):
        for linha in ler_arquivo(arq).splitlines()[1:]:
            c = linha.split()
            if len(c) < 10:
                continue
            try:
                li, lp = c[1].split(':')
                ri, rp = c[2].split(':')
                st = c[3]
                if estado_tcp and proto == 'tcp' and st != estado_tcp:
                    continue
                res.append((proto, _hex_ip(li), int(lp, 16), _hex_ip(ri), int(rp, 16), st, c[9]))
            except (ValueError, OSError):
                continue
    return res


PORTAS_RISCO = {
    21: ('FTP', 'Alerta', 'Transfere senhas sem criptografia. Prefira SFTP.'),
    23: ('Telnet', 'Critico', 'Acesso remoto sem criptografia. Desative e use SSH.'),
    25: ('SMTP', 'Info', 'Servidor de e-mail. Confira se é um servidor de e-mail de verdade.'),
    111: ('rpcbind', 'Alerta', 'Usado por NFS. Feche para a internet.'),
    139: ('NetBIOS/Samba', 'Alerta', 'Compartilhamento de arquivos. Não deixe exposto para a internet.'),
    445: ('SMB/Samba', 'Alerta', 'Compartilhamento de arquivos. Não deixe exposto para a internet.'),
    2375: ('Docker API sem TLS', 'Critico', 'Quem acessa esta porta controla a máquina inteira. Feche já.'),
    2379: ('etcd', 'Critico', 'Banco de configuração do Kubernetes exposto.'),
    3306: ('MySQL/MariaDB', 'Alerta', 'Banco de dados exposto na rede. Restrinja ao localhost ou à rede interna.'),
    3389: ('RDP (xrdp)', 'Alerta', 'Área de trabalho remota exposta. Use VPN.'),
    5432: ('PostgreSQL', 'Alerta', 'Banco de dados exposto na rede. Restrinja ao localhost ou à rede interna.'),
    5900: ('VNC', 'Critico', 'Acesso remoto geralmente sem criptografia. Use VPN ou túnel SSH.'),
    5984: ('CouchDB', 'Alerta', 'Banco de dados exposto na rede.'),
    6379: ('Redis', 'Critico', 'Redis exposto costuma não ter senha e é muito atacado.'),
    8080: ('HTTP alternativo', 'Info', 'Painel ou aplicação web. Confira se precisa estar aberto.'),
    9200: ('Elasticsearch', 'Critico', 'Elasticsearch exposto costuma vazar dados.'),
    11211: ('Memcached', 'Critico', 'Memcached exposto é usado em ataques de amplificação.'),
    27017: ('MongoDB', 'Critico', 'MongoDB exposto costuma vazar dados.'),
}


def portas_abertas():
    inodes = mapa_inodes()
    vistos = {}
    for proto, li, lp, ri, rp, st, ino in sockets():
        if proto == 'tcp' and st != '0A':      # LISTEN
            continue
        if proto == 'udp' and st != '07':
            continue
        exposta = li in ('0.0.0.0', '::')
        local = li.startswith('127.') or li == '::1'
        chave = (proto, lp)
        pid = inodes.get(ino)
        reg = vistos.get(chave)
        if not reg:
            reg = {'Protocolo': proto, 'Porta': lp, 'Enderecos': [], 'Exposta': False, 'SoLocal': True, 'Processo': '', 'Pid': 0}
            vistos[chave] = reg
        if li not in reg['Enderecos']:
            reg['Enderecos'].append(li)
        reg['Exposta'] = reg['Exposta'] or exposta
        reg['SoLocal'] = reg['SoLocal'] and local
        if pid and not reg['Pid']:
            reg['Pid'] = pid
            reg['Processo'] = nome_processo(pid)
    fechadas = {(a['Dados'].get('Protocolo'), int(a['Dados'].get('Porta', 0))): a['Id'] for a in acoes_ativas('BloqueioPorta')}
    lista = []
    for (proto, porta), r in sorted(vistos.items(), key=lambda x: (x[0][1], x[0][0])):
        risco = PORTAS_RISCO.get(porta)
        r['Servico'] = risco[0] if risco else ''
        r['Risco'] = risco[1] if risco and not r['SoLocal'] else ('OK' if r['SoLocal'] else 'Info')
        r['Fechada'] = fechadas.get((proto, porta), '')
        lista.append(r)
    return lista


# ---------------------------------------------------------------------------
# Verificações (achados no mesmo formato do Mais Detect para Windows)
# ---------------------------------------------------------------------------

def os_release():
    d = {}
    for linha in ler_arquivo('/etc/os-release').splitlines():
        if '=' in linha:
            k, v = linha.split('=', 1)
            d[k.strip()] = v.strip().strip('"')
    return d


# Fim do suporte padrão (conferido em 12/2026; revisar periodicamente)
FIM_SUPORTE = {
    'ubuntu': {'14.04': '2019-04-30', '16.04': '2021-04-30', '18.04': '2023-05-31', '20.04': '2025-05-31', '22.04': '2027-06-01',
               '24.04': '2029-05-31', '23.04': '2024-01-25', '23.10': '2024-07-11', '24.10': '2025-07-10', '25.04': '2026-01-15', '25.10': '2026-07-09'},
    'debian': {'8': '2020-06-30', '9': '2022-06-30', '10': '2024-06-30', '11': '2026-08-31', '12': '2028-06-30', '13': '2030-06-30'},
    'rhel': {'6': '2020-11-30', '7': '2024-06-30', '8': '2029-05-31', '9': '2032-05-31', '10': '2035-05-31'},
    'centos': {'6': '2020-11-30', '7': '2024-06-30', '8': '2021-12-31'},
    'almalinux': {'8': '2029-03-01', '9': '2032-05-31', '10': '2035-05-31'},
    'rocky': {'8': '2029-05-31', '9': '2032-05-31', '10': '2035-05-31'},
    'ol': {'7': '2024-12-31', '8': '2029-07-31', '9': '2032-06-30'},
    'sles': {'12': '2024-10-31', '15': '2031-07-31'},
}


class Coleta(object):
    def __init__(self):
        self.achados = []
        self.inventario = {}

    def add(self, cat, item, status, detalhe='', recomendacao='', correcao=''):
        if ANALISE:
            # Cliente de análise não corrige nada: só a recomendação, sem apontar para o painel
            recomendacao = recomendacao.replace(' Correção disponível no painel.', '').replace(' O Mais Detect bloqueia atacantes, mas não substitui o firewall.', '')
            correcao = ''
        a = {'Categoria': cat, 'Item': item, 'Status': status, 'Detalhe': detalhe, 'Recomendacao': recomendacao}
        if correcao:
            a['Correcao'] = correcao
        self.achados.append(a)

    def checar(self, nome, func, *args):
        try:
            func(*args)
        except Exception as ex:
            self.add(nome, 'Falha na verificação', 'Erro', '%s: %s' % (type(ex).__name__, ex))
            log('[Erro] Verificação %s: %s' % (nome, traceback.format_exc().splitlines()[-1]))


def chk_sistema(c):
    o = os_release()
    uname = platform.uname()
    up = float(ler_arquivo('/proc/uptime', '0 0').split()[0])
    boot = agora() - timedelta(seconds=up)
    mem_kb = 0
    for linha in ler_arquivo('/proc/meminfo').splitlines():
        if linha.startswith('MemTotal:'):
            mem_kb = int(linha.split()[1])
    fab = ler_arquivo('/sys/class/dmi/id/sys_vendor').strip()
    mod = ler_arquivo('/sys/class/dmi/id/product_name').strip()
    virt = ''
    if existe('systemd-detect-virt'):
        virt = cmd(['systemd-detect-virt'], 10)[1].strip()
    c.inventario['Sistema'] = {
        'Maquina': socket.gethostname(), 'SO': o.get('PRETTY_NAME', 'Linux'), 'Versao': o.get('VERSION_ID', ''),
        'Distribuicao': o.get('ID', ''), 'Kernel': uname.release, 'Arquitetura': uname.machine,
        'UltimoBoot': iso(boot), 'Fabricante': fab, 'Modelo': mod, 'Virtualizacao': virt if virt != 'none' else '',
        'MemoriaGB': round(mem_kb / 1048576.0, 1), 'Python': platform.python_version(),
    }
    dist = o.get('ID', '').lower()
    ver = o.get('VERSION_ID', '')
    tabela = FIM_SUPORTE.get(dist)
    if tabela is None:
        for alt in (o.get('ID_LIKE', '') or '').split():
            if alt in FIM_SUPORTE and dist not in ('fedora',):
                tabela = None  # derivadas têm calendário próprio
    fim = None
    if tabela:
        fim = tabela.get(ver) or tabela.get(ver.split('.')[0])
    nome = o.get('PRETTY_NAME', 'Linux')
    if fim:
        dfim = datetime.strptime(fim, '%Y-%m-%d')
        if dfim < agora():
            c.add('Sistema', 'Sistema fora de suporte', 'Critico', '%s: suporte terminou em %s.' % (nome, dfim.strftime('%d/%m/%Y')),
                  'Atualize para uma versão com suporte (ou contrate suporte estendido, como Ubuntu Pro ou ELS).')
        elif dfim < agora() + timedelta(days=180):
            c.add('Sistema', 'Fim do suporte próximo', 'Alerta', '%s: suporte termina em %s.' % (nome, dfim.strftime('%d/%m/%Y')),
                  'Planeje a atualização para a próxima versão.')
        else:
            c.add('Sistema', 'Versão do sistema', 'OK', '%s (suporte até %s), kernel %s' % (nome, dfim.strftime('%m/%Y'), uname.release))
    else:
        c.add('Sistema', 'Versão do sistema', 'Info', '%s, kernel %s' % (nome, uname.release), 'Confira o ciclo de vida desta distribuição.')
    dias = up / 86400
    if dias > 30:
        c.add('Sistema', 'Máquina sem reiniciar', 'Alerta', 'Ligada há %d dias.' % dias, 'Reinicie para aplicar atualizações do kernel.')
    precisa = os.path.exists('/var/run/reboot-required')
    if not precisa and existe('needs-restarting'):
        precisa = cmd(['needs-restarting', '-r'], 60)[0] == 1
    if precisa:
        pac = ler_arquivo('/var/run/reboot-required.pkgs').split()
        c.add('Sistema', 'Reinício pendente', 'Alerta', 'Atualizações instaladas pedem reinício%s.' % (' (' + ', '.join(pac[:5]) + ')' if pac else ''),
              'Reinicie a máquina num horário combinado.')


def gerenciador():
    for g in ('apt-get', 'dnf', 'yum', 'zypper', 'apk', 'pacman'):
        if existe(g):
            return g
    return ''


def chk_atualizacoes(c, completo):
    g = gerenciador()
    if not completo:
        ant = ESTADO_MOTOR.get('UltimasAtualizacoes')
        if ant:
            for a in ant:
                c.achados.append(a)
        else:
            c.add('Atualizações', 'Aguardando verificação completa', 'Info', 'As atualizações são conferidas na verificação completa.')
        return
    res = []
    pend, seg, nomes = 0, 0, []
    if g == 'apt-get':
        cmd(['apt-get', 'update', '-qq'], 300)
        cod, s = cmd(['apt-get', '-s', '-o', 'Debug::NoLocking=1', 'dist-upgrade'], 300)
        for linha in s.splitlines():
            if linha.startswith('Inst '):
                pend += 1
                nomes.append(linha.split()[1])
                if '-security' in linha or 'Security' in linha:
                    seg += 1
    elif g in ('dnf', 'yum'):
        cod, s = cmd([g, '-q', 'check-update'], 300)
        if cod == 100:
            for linha in s.splitlines():
                p = linha.split()
                if len(p) == 3 and '.' in p[0] and not linha.startswith(' '):
                    pend += 1
                    nomes.append(p[0])
        cod2, s2 = cmd([g, '-q', 'updateinfo', 'list', 'security'], 300) if g == 'dnf' else cmd([g, '-q', 'updateinfo', 'list', 'security'], 300)
        if cod2 == 0:
            seg = len([l for l in s2.splitlines() if l.strip() and not l.startswith('Last metadata')])
    elif g == 'zypper':
        cod, s = cmd(['zypper', '-q', '--non-interactive', 'list-updates'], 300)
        for linha in s.splitlines():
            if linha.startswith('v ') or re.match(r'^v\s+\|', linha):
                pend += 1
                nomes.append(linha.split('|')[2].strip() if '|' in linha else linha)
        cod2, s2 = cmd(['zypper', '-q', '--non-interactive', 'list-patches', '--category', 'security'], 300)
        seg = len([l for l in s2.splitlines() if '| security' in l and 'needed' in l])
    elif g == 'apk':
        cmd(['apk', 'update', '-q'], 300)
        cod, s = cmd(['apk', 'version', '-l', '<'], 300)
        for linha in s.splitlines()[1:]:
            if '<' in linha:
                pend += 1
                nomes.append(linha.split()[0])
    elif g == 'pacman':
        cod, s = cmd(['pacman', '-Qu'], 300)
        for linha in s.splitlines():
            if linha.strip():
                pend += 1
                nomes.append(linha.split()[0])
    if not g:
        res.append({'Categoria': 'Atualizações', 'Item': 'Gerenciador de pacotes', 'Status': 'Info', 'Detalhe': 'Não encontrei apt, dnf, yum, zypper, apk ou pacman.', 'Recomendacao': ''})
    elif pend == 0:
        res.append({'Categoria': 'Atualizações', 'Item': 'Sistema atualizado', 'Status': 'OK', 'Detalhe': 'Nenhuma atualização pendente (%s).' % g, 'Recomendacao': ''})
    else:
        st = 'Critico' if seg > 0 else 'Alerta'
        det = '%d atualização(ões) pendente(s)%s: %s%s' % (pend, (', %d de segurança' % seg) if seg else '', ', '.join(nomes[:12]), '...' if len(nomes) > 12 else '')
        rec = {'apt-get': 'sudo apt-get update && sudo apt-get upgrade', 'dnf': 'sudo dnf upgrade', 'yum': 'sudo yum update',
               'zypper': 'sudo zypper patch', 'apk': 'apk upgrade', 'pacman': 'pacman -Syu'}.get(g, '')
        res.append({'Categoria': 'Atualizações', 'Item': 'Atualizações pendentes', 'Status': st, 'Detalhe': det, 'Recomendacao': 'Instale as atualizações: ' + rec})
    # Atualização automática de segurança
    auto = None
    if g == 'apt-get':
        txt = ler_arquivo('/etc/apt/apt.conf.d/20auto-upgrades') + ler_arquivo('/etc/apt/apt.conf.d/10periodic')
        auto = os.path.exists('/usr/bin/unattended-upgrade') and re.search(r'Unattended-Upgrade\s+"1"', txt) is not None
        rec = 'sudo apt-get install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades'
    elif g in ('dnf', 'yum'):
        _, s = cmd(['systemctl', 'is-enabled', 'dnf-automatic.timer'], 10)
        _, s2 = cmd(['systemctl', 'is-enabled', 'dnf-automatic-install.timer'], 10)
        _, s3 = cmd(['systemctl', 'is-enabled', 'yum-cron'], 10)
        auto = 'enabled' in (s + s2 + s3)
        rec = 'Instale e ative o dnf-automatic (ou yum-cron) com upgrade_type = security.'
    if auto is not None:
        if auto:
            res.append({'Categoria': 'Atualizações', 'Item': 'Atualização automática de segurança', 'Status': 'OK', 'Detalhe': 'Ativada.', 'Recomendacao': ''})
        else:
            res.append({'Categoria': 'Atualizações', 'Item': 'Atualização automática de segurança', 'Status': 'Alerta', 'Detalhe': 'Desativada.', 'Recomendacao': rec})
    ESTADO_MOTOR['UltimasAtualizacoes'] = res
    ESTADO_MOTOR['PacotesPendentes'] = nomes
    c.achados.extend(res)


def chk_firewall(c):
    ativo = []
    if existe('ufw'):
        s = cmd(['ufw', 'status'], 15)[1]
        if 'Status: active' in s:
            ativo.append('ufw')
    if existe('firewall-cmd'):
        if cmd(['firewall-cmd', '--state'], 15)[1].strip() == 'running':
            ativo.append('firewalld')
    if existe('nft') and not ativo:
        s = cmd(['nft', 'list', 'ruleset'], 15)[1]
        for m in re.finditer(r'table (\S+) (\S+) \{', s):
            if m.group(2) != TABELA_NFT and re.search(r'hook input[^;]*;[^}]*policy drop', s):
                ativo.append('nftables')
                break
    if existe('iptables') and not ativo:
        s = cmd(['iptables', '-w', '-S', 'INPUT'], 15)[1]
        if '-P INPUT DROP' in s or re.search(r'-A INPUT .*-j (DROP|REJECT)', s.replace('-j MAISDETECT', '')):
            ativo.append('iptables')
    if ativo:
        c.add('Firewall', 'Firewall ativo', 'OK', 'Ativo: ' + ', '.join(ativo))
    else:
        c.add('Firewall', 'Firewall sem regra de bloqueio', 'Alerta', 'Nenhum firewall com política de bloqueio na entrada (ufw, firewalld, nftables ou iptables).',
              ('Ative o firewalld liberando só o necessário (sudo systemctl enable --now firewalld; sudo firewall-cmd --permanent --add-service=ssh; sudo firewall-cmd --reload).'
               if existe('firewall-cmd') or gerenciador() in ('dnf', 'yum') else 'Ative um firewall liberando só o necessário (ex.: sudo ufw allow OpenSSH && sudo ufw enable).') + ' O Mais Detect bloqueia atacantes, mas não substitui o firewall.')
    if ANALISE:
        return
    if FIREWALL.detectar():
        if FIREWALL.ativo():
            c.add('Firewall', 'Bloqueios do Mais Detect', 'OK', 'Regras do Mais Detect ativas (%s).' % FIREWALL.motor)
    else:
        c.add('Firewall', 'Bloqueios do Mais Detect', 'Alerta', 'Sem nftables nem iptables: o Mais Detect não consegue bloquear IPs.', 'Instale o pacote nftables.')


def chk_portas(c):
    lista = portas_abertas()
    ESTADO_MOTOR['Portas'] = lista
    c.inventario['Portas'] = lista
    expostas = [p for p in lista if p['Exposta'] and not p['Fechada']]
    for p in expostas:
        r = PORTAS_RISCO.get(p['Porta'])
        if r and r[1] in ('Critico', 'Alerta'):
            c.add('Portas', 'Porta %d/%s exposta (%s)' % (p['Porta'], p['Protocolo'], r[0]), r[1],
                  'Aberta para a rede em %s pelo processo %s.' % (', '.join(p['Enderecos']), p['Processo'] or '?'), r[2])
    ssh = [p for p in expostas if p['Porta'] == 22 and p['Protocolo'] == 'tcp']
    if ssh:
        c.add('Portas', 'SSH exposto na porta 22', 'Info', 'O SSH aceita conexões de qualquer rede.',
              'Se a máquina está na internet, restrinja o SSH por firewall/VPN ou use só chave. A força bruta é bloqueada pelo Mais Detect.')
    c.add('Portas', 'Portas abertas', 'Info', '%d porta(s) escutando, %d expostas para a rede.' % (len(lista), len(expostas)))


def sshd_efetivo():
    cfg = {}
    if existe('sshd') or os.path.exists('/usr/sbin/sshd'):
        prog = shutil.which('sshd') or '/usr/sbin/sshd'
        cod, s = cmd([prog, '-T'], 20)
        if cod == 0:
            for linha in s.splitlines():
                p = linha.split(None, 1)
                if len(p) == 2:
                    cfg[p[0].lower()] = p[1].strip()
            return cfg
    for linha in ler_arquivo('/etc/ssh/sshd_config').splitlines():
        linha = linha.strip()
        if not linha or linha.startswith('#'):
            continue
        if linha.lower().startswith('match '):
            break
        p = linha.split(None, 1)
        if len(p) == 2 and p[0].lower() not in cfg:
            cfg[p[0].lower()] = p[1].strip()
    return cfg


def chk_ssh(c):
    if not (os.path.exists('/etc/ssh/sshd_config') or existe('sshd')):
        c.add('SSH', 'Servidor SSH', 'Info', 'Servidor SSH não instalado.')
        return
    s = sshd_efetivo()
    prl = s.get('permitrootlogin', 'prohibit-password').lower()
    if prl == 'yes':
        c.add('SSH', 'Root entra por senha no SSH', 'Critico', 'PermitRootLogin yes.', 'Use PermitRootLogin prohibit-password (só com chave). Correção disponível no painel.', 'ssh_root')
    else:
        c.add('SSH', 'Login do root no SSH', 'OK', 'PermitRootLogin %s.' % prl)
    if s.get('permitemptypasswords', 'no').lower() == 'yes':
        c.add('SSH', 'SSH aceita senha vazia', 'Critico', 'PermitEmptyPasswords yes.', 'Desative. Correção disponível no painel.', 'ssh_vazia')
    if s.get('passwordauthentication', 'yes').lower() == 'yes':
        c.add('SSH', 'SSH aceita senha', 'Info', 'PasswordAuthentication yes. A força bruta é bloqueada pelo Mais Detect.',
              'Se todos os usuários usam chave, desative a senha no SSH (PasswordAuthentication no).')
    try:
        tent = int(s.get('maxauthtries', '6'))
    except ValueError:
        tent = 6
    if tent > 4:
        c.add('SSH', 'Muitas tentativas por conexão no SSH', 'Alerta', 'MaxAuthTries %d.' % tent, 'Use MaxAuthTries 4. Correção disponível no painel.', 'ssh_tentativas')
    if s.get('x11forwarding', 'no').lower() == 'yes':
        c.add('SSH', 'X11Forwarding ligado', 'Info', 'Raramente necessário em servidor.', 'Desative se não usa. Correção disponível no painel.', 'ssh_x11')
    if s.get('protocol', '2') == '1':
        c.add('SSH', 'SSH protocolo 1', 'Critico', 'Protocolo obsoleto.', 'Use só o protocolo 2.')


def chk_contas(c):
    usuarios = []
    try:
        for p in pwd.getpwall():
            shell_login = not re.search(r'(nologin|false|sync|shutdown|halt)$', p.pw_shell or '')
            if p.pw_uid == 0 and p.pw_name != 'root':
                c.add('Contas', 'Conta com poder de root: %s' % p.pw_name, 'Critico', 'UID 0 além do root.', 'Confira essa conta. Só o root deve ter UID 0.')
            if shell_login and (p.pw_uid >= 1000 or p.pw_uid == 0) and p.pw_name != 'nobody':
                usuarios.append({'Nome': p.pw_name, 'Uid': p.pw_uid, 'Shell': p.pw_shell, 'Home': p.pw_dir})
    except Exception:
        pass
    sem_senha = []
    for linha in ler_arquivo('/etc/shadow').splitlines():
        p = linha.split(':')
        if len(p) > 1 and p[1] == '':
            sem_senha.append(p[0])
    if sem_senha:
        c.add('Contas', 'Conta sem senha', 'Critico', 'Contas sem senha: ' + ', '.join(sem_senha), 'Defina senha (passwd) ou bloqueie a conta (passwd -l).')
    admins = set()
    grupos = ler_arquivo('/etc/group')
    for linha in grupos.splitlines():
        p = linha.split(':')
        if len(p) >= 4 and p[0] in ('sudo', 'wheel', 'admin'):
            admins.update([x for x in p[3].split(',') if x])
    nopass = []
    arquivos = ['/etc/sudoers']
    if os.path.isdir('/etc/sudoers.d'):
        arquivos += [os.path.join('/etc/sudoers.d', f) for f in os.listdir('/etc/sudoers.d')]
    for a in arquivos:
        for linha in ler_arquivo(a).splitlines():
            l = linha.strip()
            if l and not l.startswith('#') and 'NOPASSWD' in l:
                nopass.append(l.split()[0])
    if nopass:
        c.add('Contas', 'sudo sem senha', 'Alerta', 'Regras NOPASSWD para: ' + ', '.join(sorted(set(nopass))[:10]),
              'Exija senha no sudo, a não ser em contas de automação conhecidas.')
    for u in usuarios:
        u['Admin'] = u['Nome'] in admins or u['Uid'] == 0
    c.inventario['Usuarios'] = usuarios
    c.add('Contas', 'Administradores', 'Info', 'Grupo sudo/wheel: %s' % (', '.join(sorted(admins)) or 'ninguém'))
    ant = ESTADO_MOTOR.get('Admins')
    if ant is not None and admins - set(ant) and not ANALISE:
        novos = ', '.join(sorted(admins - set(ant)))
        alerta_protecao('Administrador', 'Alerta', 'Novo administrador (sudo/wheel): ' + novos)
    ESTADO_MOTOR['Admins'] = sorted(admins)


def ler_sysctl(chave):
    return ler_arquivo('/proc/sys/' + chave.replace('.', '/')).strip()


SYSCTL_REFORCO = {
    'net.ipv4.tcp_syncookies': '1',
    'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.conf.default.accept_redirects': '0',
    'net.ipv4.conf.all.send_redirects': '0',
    'net.ipv4.conf.all.accept_source_route': '0',
    'net.ipv4.conf.all.log_martians': '1',
    'net.ipv4.icmp_echo_ignore_broadcasts': '1',
    'kernel.randomize_va_space': '2',
    'kernel.kptr_restrict': '1',
    'kernel.dmesg_restrict': '1',
    'fs.protected_hardlinks': '1',
    'fs.protected_symlinks': '1',
}


def chk_kernel(c):
    fora = []
    for k, v in SYSCTL_REFORCO.items():
        atual = ler_sysctl(k)
        if atual and atual != v:
            fora.append('%s=%s' % (k, atual))
    if fora:
        c.add('Sistema', 'Reforço do kernel (sysctl)', 'Alerta', 'Fora do recomendado: ' + ', '.join(fora),
              'Aplique o reforço de rede e kernel. Correção disponível no painel.', 'sysctl')
    else:
        c.add('Sistema', 'Reforço do kernel (sysctl)', 'OK', 'Parâmetros recomendados aplicados.')
    if ler_sysctl('net.ipv4.ip_forward') == '1' and not existe('docker') and not os.path.isdir('/etc/kubernetes'):
        c.add('Sistema', 'Roteamento de pacotes ligado', 'Info', 'net.ipv4.ip_forward=1.', 'Desligue se esta máquina não é roteador/VPN/containers.')
    # SELinux / AppArmor
    se = ler_arquivo('/sys/fs/selinux/enforce').strip()
    aa = ler_arquivo('/sys/module/apparmor/parameters/enabled').strip()
    if se == '1':
        c.add('Sistema', 'SELinux', 'OK', 'Em modo enforcing.')
    elif se == '0':
        c.add('Sistema', 'SELinux em modo permissivo', 'Alerta', 'SELinux só registra, não bloqueia.', 'Volte para enforcing (setenforce 1 e SELINUX=enforcing em /etc/selinux/config).')
    elif aa == 'Y':
        c.add('Sistema', 'AppArmor', 'OK', 'Ativo.')
    else:
        c.add('Sistema', 'Sem SELinux nem AppArmor', 'Info', 'Nenhum controle de acesso obrigatório ativo.', 'Ative o AppArmor (Debian/Ubuntu) ou o SELinux (RHEL e derivados).')


def chk_servicos(c):
    # Hora sincronizada
    if existe('timedatectl'):
        cod, s = cmd(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], 10)
        if cod == 0 and s.strip() == 'no':
            c.add('Sistema', 'Relógio não sincronizado', 'Alerta', 'NTP não sincronizado.', 'Ative a sincronização de hora (timedatectl set-ntp true). Logs com hora errada atrapalham a investigação.')
    # Serviços inseguros
    for svc, desc in (('telnet.socket', 'Telnet'), ('rsh.socket', 'rsh'), ('vsftpd', 'FTP (vsftpd)'), ('xinetd', 'xinetd')):
        if existe('systemctl') and cmd(['systemctl', 'is-active', svc], 10)[1].strip() == 'active':
            c.add('Serviços', 'Serviço inseguro ativo: %s' % desc, 'Alerta', '%s está rodando.' % svc, 'Desative se não usa (systemctl disable --now %s).' % svc)
    # Docker
    if os.path.exists('/var/run/docker.sock'):
        st = os.stat('/var/run/docker.sock')
        if st.st_mode & 0o002:
            c.add('Serviços', 'Docker acessível por qualquer usuário', 'Critico', '/var/run/docker.sock com permissão para todos.', 'Volte a permissão para 660 (root:docker).')
        membros = []
        for linha in ler_arquivo('/etc/group').splitlines():
            p = linha.split(':')
            if len(p) >= 4 and p[0] == 'docker':
                membros = [x for x in p[3].split(',') if x]
        if membros:
            c.add('Serviços', 'Usuários no grupo docker', 'Info', 'Equivalem a root: ' + ', '.join(membros), 'Mantenha só quem precisa.')
    # Antivírus (informativo)
    for prog, nome in (('clamd', 'ClamAV'), ('clamscan', 'ClamAV'), ('/opt/sophos-spl', 'Sophos'), ('/opt/CrowdStrike', 'CrowdStrike'),
                       ('/opt/McAfee', 'Trellix/McAfee'), ('/opt/isec', 'Trellix ENS'), ('/opt/eset', 'ESET'), ('/opt/kaspersky', 'Kaspersky')):
        if existe(prog) or (prog.startswith('/') and os.path.exists(prog)):
            c.add('Serviços', 'Antivírus/EDR', 'OK', '%s instalado.' % nome)
            break
    # auditd
    if existe('auditctl') or os.path.exists('/sbin/auditd'):
        if existe('systemctl') and cmd(['systemctl', 'is-active', 'auditd'], 10)[1].strip() != 'active':
            c.add('Serviços', 'auditd parado', 'Info', 'Auditoria do kernel instalada mas parada.', 'systemctl enable --now auditd')


def chk_arquivos(c):
    problemas = []
    for a, modo_max in (('/etc/passwd', 0o644), ('/etc/shadow', 0o640), ('/etc/group', 0o644), ('/etc/gshadow', 0o640), ('/etc/sudoers', 0o440), ('/etc/ssh/sshd_config', 0o644)):
        try:
            st = os.stat(a)
        except OSError:
            continue
        if st.st_mode & 0o777 & ~modo_max:
            problemas.append('%s (%o)' % (a, st.st_mode & 0o777))
    if problemas:
        c.add('Arquivos', 'Permissão aberta em arquivo do sistema', 'Critico', ', '.join(problemas), 'Corrija com chmod (ex.: chmod 640 /etc/shadow).')
    else:
        c.add('Arquivos', 'Permissões de arquivos do sistema', 'OK', 'passwd, shadow, group, sudoers e sshd_config corretos.')
    gravaveis = []
    for raiz in ('/etc', '/usr/bin', '/usr/sbin', '/bin', '/sbin'):
        for d, subs, arqs in os.walk(raiz):
            for nome in arqs:
                p = os.path.join(d, nome)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if (st.st_mode & 0o170000) == 0o100000 and st.st_mode & 0o002:
                    gravaveis.append(p)
            if len(gravaveis) > 20:
                break
    if gravaveis:
        c.add('Arquivos', 'Arquivos do sistema gravaveis por todos', 'Critico', ', '.join(gravaveis[:10]), 'Tire a permissão de escrita para todos (chmod o-w).')
    # Disco
    discos = []
    vistos = set()
    for linha in ler_arquivo('/proc/mounts').splitlines():
        p = linha.split()
        if len(p) < 3 or not p[0].startswith('/dev/') or p[1] in vistos:
            continue
        if p[2] in ('squashfs', 'iso9660', 'tmpfs', 'overlay'):
            continue
        vistos.add(p[1])
        try:
            v = os.statvfs(p[1])
        except OSError:
            continue
        total = v.f_blocks * v.f_frsize
        livre = v.f_bavail * v.f_frsize
        if total < 512 * 1024 * 1024:
            continue
        uso = 100.0 * (total - livre) / total if total else 0
        discos.append({'Unidade': p[1], 'Dispositivo': p[0], 'Tipo': p[2], 'TotalGB': round(total / 1073741824.0, 1),
                       'LivreGB': round(livre / 1073741824.0, 1), 'PctUso': round(uso)})
        if uso >= 95:
            c.add('Disco', 'Disco quase cheio: %s' % p[1], 'Critico', '%d%% usado (%.1f GB livres).' % (uso, livre / 1073741824.0), 'Libere espaço ou aumente o disco.')
        elif uso >= 85:
            c.add('Disco', 'Disco enchendo: %s' % p[1], 'Alerta', '%d%% usado (%.1f GB livres).' % (uso, livre / 1073741824.0), 'Acompanhe e libere espaço.')
    c.inventario['Discos'] = discos
    # Criptografia de disco (informativo)
    if existe('lsblk'):
        s = cmd(['lsblk', '-o', 'TYPE'], 10)[1]
        if 'crypt' in s:
            c.add('Disco', 'Criptografia de disco', 'OK', 'Há volume LUKS.')
        else:
            c.add('Disco', 'Criptografia de disco', 'Info', 'Nenhum volume LUKS.', 'Em notebooks, use criptografia de disco.')


def chk_forca_bruta(c):
    fb = SENTINELA.resumo_falhas()
    if fb['h1'] >= 50:
        c.add('Contas', 'Força bruta na última hora', 'Critico', '%d falhas de login na última hora (%d origens).' % (fb['h1'], fb['ips1']), 'Os IPs que passarem do limite são bloqueados automaticamente.')
    elif fb['h24'] >= 20:
        c.add('Contas', 'Falhas de login em 24 h', 'Alerta', '%d falhas de login em 24 h (%d origens).' % (fb['h24'], fb['ips24']), 'Confira a aba Proteção.')
    else:
        c.add('Contas', 'Falhas de login em 24 h', 'OK', '%d falhas.' % fb['h24'])


def chk_protecao(c, cfg):
    st = status_protecao(cfg)
    if not st['Instalada']:
        c.add('Proteção', 'Proteção desligada', 'Alerta', 'O bloqueio automático está desligado neste painel.', 'Ligue na aba Proteção.')
    elif not st['Sentinela']['Rodando']:
        c.add('Proteção', 'Monitor em tempo real parado', 'Alerta', st['Sentinela'].get('Erro') or 'Sem sinal de vida.', 'Veja o log em ' + ARQ_LOG)
    else:
        c.add('Proteção', 'Proteção ativa', 'OK', '%d IP(s) bloqueados, %d redes de listas.' % (st['BloqueiosAtivos'], st['RedesListas']))
    if st['Instalada'] and FIREWALL.erro:
        c.add('Proteção', 'Erro no firewall', 'Alerta', FIREWALL.erro, 'Confira se o nftables ou iptables está instalado.')


def chk_inventario(c):
    cpu = ''
    nucleos = 0
    for linha in ler_arquivo('/proc/cpuinfo').splitlines():
        if linha.startswith('model name') and not cpu:
            cpu = linha.split(':', 1)[1].strip()
        if linha.startswith('processor'):
            nucleos += 1
    c.inventario['Hardware'] = {'Processador': cpu, 'Nucleos': nucleos, 'Serial': ler_arquivo('/sys/class/dmi/id/product_serial').strip(),
                                'Bios': ler_arquivo('/sys/class/dmi/id/bios_version').strip()}
    g = gerenciador()
    n = 0
    if g == 'apt-get' and existe('dpkg-query'):
        n = len(cmd(['dpkg-query', '-W', '-f', '${Package}\n'], 60)[1].splitlines())
    elif existe('rpm'):
        n = len(cmd(['rpm', '-qa'], 60)[1].splitlines())
    elif g == 'apk':
        n = len(cmd(['apk', 'info'], 60)[1].splitlines())
    c.inventario['Software'] = {'Pacotes': n, 'Gerenciador': g}
    rede = []
    c2, s = cmd(['ip', '-o', '-4', 'addr', 'show'], 10)
    for linha in s.splitlines():
        m = re.search(r'^\d+:\s+(\S+)\s+inet\s+(\S+)', linha)
        if m and m.group(1) != 'lo':
            rede.append({'Interface': m.group(1), 'Endereco': m.group(2)})
    c.inventario['Rede'] = rede


ESTADO_MOTOR = {}


def verificar(completo=False):
    cfg = carregar_config()
    c = Coleta()
    if not eh_root():
        c.add('Agente', 'Execução sem root', 'Alerta', 'Várias verificações exigem root.', 'Rode como root (o serviço já roda).')
    MOTOR['Etapa'] = 'Sistema'
    c.checar('Sistema', chk_sistema, c)
    MOTOR['Etapa'] = 'Atualizações'
    c.checar('Atualizações', chk_atualizacoes, c, completo)
    MOTOR['Etapa'] = 'Firewall'
    c.checar('Firewall', chk_firewall, c)
    MOTOR['Etapa'] = 'Portas'
    c.checar('Portas', chk_portas, c)
    MOTOR['Etapa'] = 'SSH'
    c.checar('SSH', chk_ssh, c)
    MOTOR['Etapa'] = 'Contas'
    c.checar('Contas', chk_contas, c)
    c.checar('Contas', chk_forca_bruta, c)
    MOTOR['Etapa'] = 'Kernel'
    c.checar('Sistema', chk_kernel, c)
    c.checar('Serviços', chk_servicos, c)
    MOTOR['Etapa'] = 'Arquivos e discos'
    c.checar('Arquivos', chk_arquivos, c)
    if not ANALISE:
        c.checar('Proteção', chk_protecao, c, cfg)
    if completo or 'Hardware' not in ESTADO_MOTOR.get('Inventario', {}):
        c.checar('Inventário', chk_inventario, c)
    else:
        for k in ('Hardware', 'Software', 'Rede'):
            if k in ESTADO_MOTOR.get('Inventario', {}):
                c.inventario[k] = ESTADO_MOTOR['Inventario'][k]
    ESTADO_MOTOR['Inventario'] = c.inventario
    MOTOR['Etapa'] = 'Montando relatório'
    resumo = {'Critico': 0, 'Alerta': 0, 'Info': 0, 'OK': 0, 'Erro': 0}
    for a in c.achados:
        if a['Status'] in resumo:
            resumo[a['Status']] += 1
    score = 100 - min(50, 10 * resumo['Critico']) - min(40, 2 * resumo['Alerta'])
    if completo:
        ESTADO_MOTOR['UltimaCompleta'] = iso()
    ant = ler_json(ARQ_ESTADO, {}) or {}
    rel = {
        'Agente': AGENTE, 'Plataforma': 'Linux', 'Cliente': cfg['Cliente'], 'Maquina': socket.gethostname(),
        'DataColeta': iso(), 'DataColetaUtc': iso_utc(), 'Admin': eh_root(), 'Pontuacao': score, 'Resumo': resumo,
        'UltimaCompleta': ESTADO_MOTOR.get('UltimaCompleta', ''), 'Achados': c.achados, 'Inventario': c.inventario,
    }
    # Diferenças em relação à verificação anterior viram eventos
    antes = set((a.get('Item'), a.get('Status')) for a in ant.get('Achados', []) if a.get('Status') in ('Critico', 'Alerta'))
    depois = set((a['Item'], a['Status']) for a in c.achados if a['Status'] in ('Critico', 'Alerta'))
    if ant:
        for item, st in sorted(depois - antes):
            EVENTOS.novo(st, 'Novo problema', item)
            if st == 'Critico':
                enviar_alerta('Criticos', 'Novo problema crítico: ' + item, 'crit' + item)
            elif st == 'Alerta':
                enviar_alerta('Alertas', 'Novo alerta: ' + item, 'al' + item)
        for item, st in sorted(antes - depois):
            if item not in [i for i, _ in depois]:
                EVENTOS.novo('OK', 'Resolvido', item)
    gravar_json(ARQ_ESTADO, rel)
    hist = ler_json(ARQ_HIST, []) or []
    hist.append({'Data': rel['DataColeta'], 'Pontuacao': score, 'Critico': resumo['Critico'], 'Alerta': resumo['Alerta']})
    gravar_json(ARQ_HIST, hist[-3000:])
    MOTOR['Etapa'] = 'Aguardando'
    return rel


# ---------------------------------------------------------------------------
# Correções (reforços reversíveis)
# ---------------------------------------------------------------------------

REFORCOS = {
    'ssh_root': {'Nome': 'SSH: root só entra com chave', 'Tipo': 'ssh', 'Chave': 'PermitRootLogin', 'Valor': 'prohibit-password',
                 'Descricao': 'O root deixa de entrar por senha no SSH (com chave continua).', 'Risco': 'Se você entra como root por senha, configure uma chave antes.'},
    'ssh_vazia': {'Nome': 'SSH: recusar senha vazia', 'Tipo': 'ssh', 'Chave': 'PermitEmptyPasswords', 'Valor': 'no', 'Descricao': 'Contas sem senha não entram pelo SSH.', 'Risco': ''},
    'ssh_tentativas': {'Nome': 'SSH: no máximo 4 tentativas por conexão', 'Tipo': 'ssh', 'Chave': 'MaxAuthTries', 'Valor': '4', 'Descricao': 'Reduz a força bruta por conexão.', 'Risco': 'Quem tem muitas chaves no agente SSH pode precisar indicar a chave (-i).'},
    'ssh_x11': {'Nome': 'SSH: desligar X11Forwarding', 'Tipo': 'ssh', 'Chave': 'X11Forwarding', 'Valor': 'no', 'Descricao': 'Desliga o encaminhamento de janelas gráficas.', 'Risco': ''},
    'sysctl': {'Nome': 'Reforço de rede e kernel (sysctl)', 'Tipo': 'sysctl', 'Descricao': 'SYN cookies, sem redirecionamentos ICMP, ASLR, restrição de ponteiros do kernel e de links.', 'Risco': 'Roteadores e VPNs podem precisar de send_redirects.'},
}
ARQ_SSH_DROPIN = '/etc/ssh/sshd_config.d/10-maisdetect.conf'
ARQ_SYSCTL = '/etc/sysctl.d/90-maisdetect.conf'


def status_reforcos():
    s = sshd_efetivo() if (os.path.exists('/etc/ssh/sshd_config') or existe('sshd')) else {}
    ativos = {a['Alvo']: a['Id'] for a in acoes_ativas('Reforco')}
    lista = []
    for k, r in REFORCOS.items():
        if r['Tipo'] == 'ssh':
            if not s:
                continue
            atual = s.get(r['Chave'].lower(), '')
            ok = atual.lower() == r['Valor'].lower() or (k == 'ssh_root' and atual.lower() == 'no') or \
                (k == 'ssh_tentativas' and atual.isdigit() and int(atual) <= 4)
        else:
            atual = ', '.join('%s=%s' % (x, ler_sysctl(x)) for x in SYSCTL_REFORCO if ler_sysctl(x) and ler_sysctl(x) != SYSCTL_REFORCO[x])
            ok = atual == ''
        lista.append({'Id': k, 'Nome': r['Nome'], 'Descricao': r['Descricao'], 'Risco': r['Risco'], 'Aplicado': ok,
                      'Atual': atual, 'AcaoId': ativos.get(k, '')})
    return lista


def recarregar_ssh():
    prog = shutil.which('sshd') or '/usr/sbin/sshd'
    cod, s = cmd([prog, '-t'], 20)
    if cod != 0:
        return False, 'Configuração do SSH inválida: ' + s.strip()[:300]
    for svc in ('ssh', 'sshd'):
        if cmd(['systemctl', 'reload', svc], 30)[0] == 0:
            return True, ''
    if cmd(['service', 'ssh', 'reload'], 30)[0] == 0 or cmd(['service', 'sshd', 'reload'], 30)[0] == 0:
        return True, ''
    return True, 'Configuração salva; recarregue o SSH manualmente.'


def aplicar_reforco(ident):
    r = REFORCOS.get(ident)
    if not r:
        return False, 'Reforço desconhecido.'
    for a in acoes_ativas('Reforco'):
        if a['Alvo'] == ident:
            return True, 'Já aplicado pelo Mais Detect.'
    if r['Tipo'] == 'ssh':
        principal = ler_arquivo('/etc/ssh/sshd_config')
        usa_dropin = re.search(r'^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf', principal, re.M | re.I) is not None
        alvo_arq = ARQ_SSH_DROPIN if usa_dropin else '/etc/ssh/sshd_config'
        antes = ler_arquivo(alvo_arq, None)
        linhas = (antes or '').splitlines()
        linhas = [l for l in linhas if not re.match(r'^\s*%s\s' % r['Chave'], l, re.I) or not l.rstrip().endswith('# MaisDetect')]
        nova = '%s %s  # MaisDetect' % (r['Chave'], r['Valor'])
        if usa_dropin:
            if not linhas:
                linhas = ['# Reforços aplicados pelo Mais Detect (desfaça pelo painel)']
            linhas.append(nova)
        else:
            linhas.insert(0, nova)   # sshd usa o primeiro valor encontrado
        os.makedirs(os.path.dirname(alvo_arq), exist_ok=True)
        with open(alvo_arq, 'w', encoding='utf-8') as f:
            f.write('\n'.join(linhas) + '\n')
        if antes is None:
            os.chmod(alvo_arq, 0o600)
        ok, msg = recarregar_ssh()
        if not ok:
            if antes is None:
                os.remove(alvo_arq)
            else:
                with open(alvo_arq, 'w', encoding='utf-8') as f:
                    f.write(antes)
            return False, msg
        nova_acao('Reforco', ident, r['Nome'], {'Arquivo': alvo_arq, 'Chave': r['Chave']})
        return True, msg or 'Aplicado.'
    if r['Tipo'] == 'sysctl':
        anteriores = {}
        for k, v in SYSCTL_REFORCO.items():
            atual = ler_sysctl(k)
            if atual and atual != v:
                anteriores[k] = atual
                cmd(['sysctl', '-q', '-w', '%s=%s' % (k, v)], 10)
        txt = '# Reforço aplicado pelo Mais Detect (desfaça pelo painel)\n' + ''.join('%s = %s\n' % (k, v) for k, v in SYSCTL_REFORCO.items())
        with open(ARQ_SYSCTL, 'w', encoding='utf-8') as f:
            f.write(txt)
        nova_acao('Reforco', ident, r['Nome'], {'Anteriores': anteriores, 'Arquivo': ARQ_SYSCTL})
        return True, 'Aplicado.'
    return False, 'Tipo desconhecido.'


def desfazer_reforco(a):
    d = a.get('Dados') or {}
    r = REFORCOS.get(a['Alvo'], {})
    if r.get('Tipo') == 'ssh':
        arq = d.get('Arquivo')
        txt = ler_arquivo(arq, None)
        if txt is not None:
            linhas = [l for l in txt.splitlines() if not (re.match(r'^\s*%s\s' % d.get('Chave'), l, re.I) and l.rstrip().endswith('# MaisDetect'))]
            resto = [l for l in linhas if l.strip() and not l.startswith('#')]
            if arq == ARQ_SSH_DROPIN and not resto:
                os.remove(arq)
            else:
                with open(arq, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(linhas) + '\n')
        ok, msg = recarregar_ssh()
        return ok, msg or 'Desfeito.'
    if r.get('Tipo') == 'sysctl':
        for k, v in (d.get('Anteriores') or {}).items():
            cmd(['sysctl', '-q', '-w', '%s=%s' % (k, v)], 10)
        try:
            os.remove(d.get('Arquivo') or ARQ_SYSCTL)
        except OSError:
            pass
        return True, 'Desfeito.'
    return True, 'Desfeito.'


def fechar_porta(porta, proto='tcp'):
    porta = int(porta)
    if porta < 1 or porta > 65535:
        return False, 'Porta inválida.'
    proto = 'udp' if proto == 'udp' else 'tcp'
    for a in acoes_ativas('BloqueioPorta'):
        if int(a['Dados'].get('Porta', 0)) == porta and a['Dados'].get('Protocolo') == proto:
            return True, 'Já fechada.'
    nova_acao('BloqueioPorta', '%d/%s' % (porta, proto), 'Fechada pelo painel', {'Porta': porta, 'Protocolo': proto})
    ok = FIREWALL.aplicar(carregar_config(), True)
    return ok, 'Fechada (as redes liberadas continuam acessando).' if ok else FIREWALL.erro


# ---------------------------------------------------------------------------
# Sentinela: força bruta em tempo real, mineração e ransomware
# ---------------------------------------------------------------------------

RE_FALHA = [
    (re.compile(r'Failed (?:password|keyboard-interactive/pam) for (?!invalid user )(\S+) from ([0-9a-fA-F:.]+)'), 'SSH'),
    (re.compile(r'Invalid user (\S*) from ([0-9a-fA-F:.]+)'), 'SSH'),
    (re.compile(r'Did not receive identification string from ([0-9a-fA-F:.]+)'), None),
    (re.compile(r'pure-ftpd.*\(\?@([0-9a-fA-F:.]+)\) \[WARNING\] Authentication failed for user \[(\S*)\]'), 'FTP'),
    (re.compile(r'vsftpd.*FAIL LOGIN: Client "(?:::ffff:)?([0-9a-fA-F:.]+)"'), 'FTP'),
    (re.compile(r'dovecot.*auth failed.*rip=([0-9a-fA-F:.]+)'), 'E-mail'),
    (re.compile(r'postfix/smtpd.*\[([0-9a-fA-F:.]+)\]: SASL \S+ authentication failed'), 'SMTP'),
]


def extrair_falha(linha):
    for rx, fonte in RE_FALHA:
        m = rx.search(linha)
        if not m or not fonte:
            continue
        g = m.groups()
        if fonte == 'SSH':
            return g[1], g[0], fonte
        if fonte == 'FTP' and len(g) == 2 and rx.pattern.startswith('pure'):
            return g[0], g[1], fonte
        return g[0], '', fonte
    return None


class Sentinela(object):
    def __init__(self):
        self.falhas = {}          # ip -> [timestamps]
        self.hist = []            # (ts, ip) 24 h
        self.rodando = False
        self.modo = ''
        self.erro = ''
        self.etapa = ''
        self.ultima = ''
        self.pulso = 0
        self.cpu_ant = {}
        self.cpu_alta = {}
        self.alertas_min = {}
        self.cifragem = []
        self.iscas = set()

    # ----- força bruta
    def registrar_falha(self, ip, usuario, fonte):
        if not ip_valido(ip):
            return
        cfg = carregar_config()
        fb = cfg['Protecao']['ForcaBruta']
        t = time.time()
        with TRAVA:
            lst = self.falhas.setdefault(ip, [])
            lst.append(t)
            janela = int(fb.get('JanelaMinutos') or 10) * 60
            self.falhas[ip] = [x for x in lst if t - x <= janela]
            self.hist.append((t, ip))
            if len(self.hist) > 200000:
                self.hist = self.hist[-100000:]
            lst = self.falhas[ip]
        if not cfg.get('ProtecaoAutomatica') or not fb.get('Ativo'):
            return
        raj_n = int(fb.get('RajadaFalhas') or 2)
        raj_s = float(fb.get('RajadaSegundos') or 3)
        rajada = len([x for x in lst if t - x <= raj_s]) >= raj_n
        if rajada or len(lst) >= int(fb.get('Limite') or 5):
            motivo = 'Força bruta %s: %d falhas%s%s' % (fonte, len(lst), ' em %gs' % raj_s if rajada else ' em %d min' % (janela // 60),
                                                         (' (usuário %s)' % usuario) if usuario else '')
            a, msg = bloquear_ip(ip, motivo, int(fb.get('BloqueioHoras') or 24), True)
            if a and msg == 'Bloqueado.':
                self.ultima = iso_utc()
                with TRAVA:
                    self.falhas.pop(ip, None)
                alerta_protecao('ForcaBruta', 'Alerta', 'IP %s bloqueado: %s' % (ip, motivo), 'fb' + ip)

    def resumo_falhas(self):
        t = time.time()
        with TRAVA:
            self.hist = [h for h in self.hist if t - h[0] <= 86400]
            h1 = [h for h in self.hist if t - h[0] <= 3600]
            return {'h1': len(h1), 'h24': len(self.hist), 'ips1': len(set(h[1] for h in h1)), 'ips24': len(set(h[1] for h in self.hist))}

    def top_ips(self, n=20):
        cont = {}
        with TRAVA:
            for _, ip in self.hist:
                cont[ip] = cont.get(ip, 0) + 1
        return sorted(cont.items(), key=lambda x: -x[1])[:n]

    def ler_logs(self):
        """Segue o journal do systemd, ou os arquivos auth.log/secure."""
        while True:
            try:
                if existe('journalctl') and os.path.isdir('/run/systemd/system'):
                    self.modo = 'journal'
                    p = subprocess.Popen(['journalctl', '-f', '-n', '0', '-q', '-o', 'short', '_TRANSPORT=syslog', '+', '_TRANSPORT=journal',
                                          '+', '_TRANSPORT=stdout'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    for linha in iter(p.stdout.readline, b''):
                        self.pulso = time.time()
                        r = extrair_falha(linha.decode('utf-8', 'replace'))
                        if r:
                            self.registrar_falha(*r)
                    p.wait()
                else:
                    self.modo = 'arquivo'
                    self._seguir_arquivos()
            except Exception as ex:
                self.erro = 'Leitura de logs: %s' % ex
                log('[Erro] ' + self.erro)
            time.sleep(5)

    def _seguir_arquivos(self):
        arqs = [a for a in ('/var/log/auth.log', '/var/log/secure', '/var/log/messages') if os.path.exists(a)]
        if not arqs:
            self.erro = 'Nenhum log de autenticação encontrado (journal, auth.log ou secure).'
            time.sleep(60)
            return
        abertos = {}
        for a in arqs[:2]:
            f = open(a, 'r', encoding='utf-8', errors='replace')
            f.seek(0, 2)
            abertos[a] = (f, os.stat(a).st_ino)
        while True:
            algo = False
            for a, (f, ino) in list(abertos.items()):
                linha = f.readline()
                while linha:
                    algo = True
                    r = extrair_falha(linha)
                    if r:
                        self.registrar_falha(*r)
                    linha = f.readline()
                try:
                    st = os.stat(a)
                    if st.st_ino != ino or st.st_size < f.tell():
                        f.close()
                        f = open(a, 'r', encoding='utf-8', errors='replace')
                        abertos[a] = (f, st.st_ino)
                except OSError:
                    pass
            self.pulso = time.time()
            if not algo:
                time.sleep(1)

    def carregar_historico(self):
        """Na partida, conta as falhas das últimas 24 h (para o painel)."""
        if existe('journalctl') and os.path.isdir('/run/systemd/system'):
            cod, s = cmd(['journalctl', '--since', '-24h', '-q', '-o', 'short-unix', '--no-pager', '-g', 'Failed|Invalid user|auth failed|FAIL LOGIN|authentication failed'], 120)
            if cod != 0:
                cod, s = cmd(['journalctl', '--since', '-24h', '-q', '-o', 'short-unix', '--no-pager'], 180)
            for linha in s.splitlines()[-200000:]:
                r = extrair_falha(linha)
                if r and ip_valido(r[0]):
                    try:
                        ts = float(linha.split()[0])
                    except (ValueError, IndexError):
                        ts = time.time()
                    self.hist.append((ts, r[0]))

    # ----- mineração
    def vigiar_mineracao(self):
        nomes = re.compile(r'(xmrig|xmr-stak|minerd|cpuminer|ccminer|cgminer|bfgminer|nbminer|t-rex|lolminer|phoenixminer|ethminer|nanominer|'
                           r'srbminer|teamredminer|kdevtmpfsi|kinsing|sysrv|xmrigdaemon)', re.I)
        cmdl = re.compile(r'(stratum\+(tcp|ssl|tls)://|--donate-level|--cpu-max-threads-hint|-o\s+\S*pool\S*:\d+|nicehash|minexmr|supportxmr|nanopool|2miners|hashvault)', re.I)
        portas_pool = set([3333, 4444, 5555, 6666, 7777, 8888, 9999, 14433, 14444, 45560, 45700, 20535, 10128])
        hz = os.sysconf('SC_CLK_TCK')
        ncpu = os.cpu_count() or 1
        while True:
            try:
                cfg = carregar_config()
                mc = cfg['Protecao']['Mineracao']
                if not (cfg.get('ProtecaoAutomatica') and mc.get('Ativo')):
                    time.sleep(30)
                    continue
                permitidos = [x.lower() for x in mc.get('ProcessosPermitidos') or []]
                agora_t = time.time()
                atuais = {}
                for pid in os.listdir('/proc'):
                    if not pid.isdigit():
                        continue
                    st = ler_arquivo('/proc/%s/stat' % pid)
                    if not st:
                        continue
                    try:
                        resto = st[st.rindex(')') + 2:].split()
                        ticks = int(resto[11]) + int(resto[12])
                    except (ValueError, IndexError):
                        continue
                    atuais[int(pid)] = ticks
                conexoes = None
                for pid, ticks in atuais.items():
                    ant = self.cpu_ant.get(pid)
                    cpu = 0.0
                    if ant:
                        dt = agora_t - ant[1]
                        if dt > 0:
                            cpu = 100.0 * (ticks - ant[0]) / hz / dt / ncpu
                    nome = nome_processo(pid)
                    if nome.lower() in permitidos or pid == os.getpid():
                        continue
                    linha = None
                    forte = ''
                    if nomes.search(nome):
                        forte = 'nome conhecido de minerador (%s)' % nome
                    elif cpu >= 25:
                        linha = linha_comando(pid)
                        if cmdl.search(linha):
                            forte = 'linha de comando de mineração'
                    if cpu >= float(mc.get('CpuLimite') or 70):
                        ini = self.cpu_alta.setdefault(pid, agora_t)
                        dur = agora_t - ini
                        if not forte and dur >= 120:
                            if conexoes is None:
                                conexoes = self._conexoes_por_pid()
                            if any(rp in portas_pool for _, rp in conexoes.get(pid, [])):
                                forte = 'CPU alta e conexão em porta de pool'
                        if not forte and dur >= int(mc.get('CpuMinutos') or 10) * 60:
                            ch = 'cpu%d' % pid
                            if agora_t - self.alertas_min.get(ch, 0) > 6 * 3600:
                                self.alertas_min[ch] = agora_t
                                alerta_protecao('Mineracao', 'Alerta', 'Processo %s (PID %d) usando %d%% da CPU há %d min. Confira se é esperado.' % (nome, pid, cpu, dur // 60), ch)
                    else:
                        self.cpu_alta.pop(pid, None)
                    if forte:
                        self._responder_mineracao(pid, nome, forte, mc)
                self.cpu_ant = {p: (t, agora_t) for p, t in atuais.items()}
                for p in list(self.cpu_alta):
                    if p not in atuais:
                        self.cpu_alta.pop(p, None)
            except Exception as ex:
                log('[Erro] Mineração: %s' % ex)
            time.sleep(30)

    def _conexoes_por_pid(self):
        inodes = mapa_inodes()
        res = {}
        for proto, li, lp, ri, rp, st, ino in sockets():
            if proto == 'tcp' and st == '01':
                pid = inodes.get(ino)
                if pid:
                    res.setdefault(pid, []).append((ri, rp))
        return res

    def _responder_mineracao(self, pid, nome, motivo, mc):
        ch = 'min%d' % pid
        if time.time() - self.alertas_min.get(ch, 0) < 3600:
            return
        for a in acoes_ativas('ProcessoSuspenso'):
            if int((a.get('Dados') or {}).get('Pid') or 0) == pid:
                return
        if ler_arquivo('/proc/%d/stat' % pid).split(') ')[-1][:1] == 'T':
            return      # já parado (pelo Mais Detect ou por alguém)
        self.alertas_min[ch] = time.time()
        acoes = []
        if mc.get('BloquearPool'):
            conex = self._conexoes_por_pid().get(pid, [])
            for ri, rp in conex:
                ipo = ip_valido(ri)
                if ipo and not ipo.is_private and not ipo.is_loopback:
                    nova_acao('BloqueioPool', ri, 'Pool de mineração (%s, porta %d)' % (nome, rp), {'Processo': nome, 'Porta': rp})
                    acoes.append('pool %s bloqueado' % ri)
            if acoes:
                FIREWALL.aplicar(carregar_config(), True)
        if mc.get('SuspenderProcesso'):
            try:
                os.kill(pid, signal.SIGSTOP)
                nova_acao('ProcessoSuspenso', '%s (PID %d)' % (nome, pid), 'Mineração: ' + motivo, {'Pid': pid, 'Processo': nome, 'Linha': linha_comando(pid)[:300]})
                acoes.append('processo suspenso')
            except OSError as ex:
                acoes.append('não consegui suspender: %s' % ex)
        self.ultima = iso_utc()
        alerta_protecao('Mineracao', 'Critico', 'Mineração detectada: %s (PID %d), %s. %s.' % (nome, pid, motivo, ', '.join(acoes) or 'só alerta'), ch)

    # ----- ransomware (inotify via ctypes)
    def vigiar_ransomware(self):
        cfg = carregar_config()
        rc = cfg['Protecao']['Ransomware']
        if not rc.get('Ativo'):
            return
        nome_libc = ctypes.util.find_library('c') or 'libc.so.6'
        try:
            libc = ctypes.CDLL(nome_libc, use_errno=True)
            fd = libc.inotify_init1(os.O_NONBLOCK | 0o2000000)
        except (OSError, AttributeError) as ex:
            self.erro = 'inotify indisponível: %s' % ex
            return
        if fd < 0:
            self.erro = 'inotify_init1 falhou'
            return
        IN_CLOSE_WRITE, IN_MOVED_TO, IN_CREATE, IN_ISDIR = 0x8, 0x80, 0x100, 0x40000000
        mascara = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE
        try:
            limite = int(ler_arquivo('/proc/sys/fs/inotify/max_user_watches', '8192').strip()) // 2
        except ValueError:
            limite = 4096
        limite = min(limite, 60000)
        watches = {}
        pular = re.compile(r'/(\.cache|\.local/share/Trash|node_modules|\.git|\.npm|\.cargo|\.rustup|\.m2|snap|proc|\.mozilla/firefox/[^/]+/cache2)(/|$)')

        def adicionar(raiz):
            for d, subs, _ in os.walk(raiz):
                if len(watches) >= limite:
                    return
                if pular.search(d):
                    subs[:] = []
                    continue
                wd = libc.inotify_add_watch(fd, d.encode('utf-8', 'surrogateescape'), mascara)
                if wd >= 0:
                    watches[wd] = d
        pastas = [p for p in rc.get('Pastas') or [] if os.path.isdir(p)]
        if rc.get('Iscas'):
            self._criar_iscas(pastas)     # antes de vigiar: criar a isca não pode disparar o alerta
        for p in pastas:
            adicionar(p)
        log('Ransomware: vigiando %d pastas' % len(watches))
        import select
        while True:
            try:
                r, _, _ = select.select([fd], [], [], 5)
                self.pulso = time.time()
                if not r:
                    continue
                n = os.read(fd, 65536)
                i = 0
                while i + 16 <= len(n):
                    wd, mask, cookie, tam = struct.unpack_from('iIII', n, i)
                    nome = n[i + 16:i + 16 + tam].rstrip(b'\0').decode('utf-8', 'surrogateescape')
                    i += 16 + tam
                    base = watches.get(wd)
                    if not base or not nome:
                        continue
                    caminho = os.path.join(base, nome)
                    if mask & IN_ISDIR:
                        if mask & (IN_CREATE | IN_MOVED_TO) and len(watches) < limite and not pular.search(caminho):
                            adicionar(caminho)
                        continue
                    if mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                        self._analisar_arquivo(caminho, rc)
            except Exception as ex:
                log('[Erro] Ransomware: %s' % ex)
                time.sleep(5)

    def _criar_iscas(self, pastas):
        for p in pastas:
            for d in [p] + [os.path.join(p, x) for x in sorted(os.listdir(p))[:50] if os.path.isdir(os.path.join(p, x))]:
                if d in ('/proc', '/sys'):
                    continue
                isca = os.path.join(d, '.~maisdetect-isca.docx')
                try:
                    if not os.path.exists(isca):
                        with open(isca, 'wb') as f:
                            f.write(b'PK\x03\x04' + b'Mais Detect - arquivo isca. Nao apague nem altere.\n' * 40)
                    with open(isca, 'rb') as f:
                        self.iscas.add((isca, hashlib.sha256(f.read()).hexdigest()))
                except OSError:
                    continue

    NOTAS = re.compile(r'(readme.*(decrypt|restore|recover)|how.?to.?(decrypt|restore|recover)|decrypt.?(files|instructions)|_readme\.txt$|restore.?files|'
                       r'recover.?files|!!!.*\.txt$|ransom|your.?files.?are.?encrypted)', re.I)
    EXT_RANSOM = re.compile(r'\.(locked|encrypted|crypt|crypted|enc|lockbit|conti|ryuk|akira|blackcat|alphv|royal|play|8base|phobos|stop|djvu|wannacry|wncry|lck|kraken|xxx)$', re.I)
    MAGIAS = {'.pdf': [b'%PDF'], '.docx': [b'PK'], '.xlsx': [b'PK'], '.pptx': [b'PK'], '.zip': [b'PK'], '.odt': [b'PK'], '.ods': [b'PK'],
              '.jpg': [b'\xff\xd8'], '.jpeg': [b'\xff\xd8'], '.png': [b'\x89PNG'], '.gif': [b'GIF8'], '.doc': [b'\xd0\xcf\x11\xe0'], '.xls': [b'\xd0\xcf\x11\xe0'],
              '.gz': [b'\x1f\x8b'], '.mp4': [b'ftyp'], '.sqlite': [b'SQLite format 3']}

    def _analisar_arquivo(self, caminho, rc):
        nome = os.path.basename(caminho)
        if nome.startswith('.~maisdetect-isca'):
            for isca, h in self.iscas:
                if isca == caminho:
                    try:
                        with open(caminho, 'rb') as f:
                            igual = hashlib.sha256(f.read()).hexdigest() == h
                    except OSError:
                        igual = False
                    if not igual:
                        self._ransom_disparar('Arquivo isca alterado: %s' % caminho, os.path.dirname(caminho), rc)
                    return
        sinal = ''
        if self.NOTAS.search(nome):
            sinal = 'bilhete de resgate (%s)' % nome
        elif self.EXT_RANSOM.search(nome):
            sinal = 'extensão de ransomware (%s)' % nome
        else:
            try:
                with open(caminho, 'rb') as f:
                    dados = f.read(4096)
            except OSError:
                return
            if len(dados) < 512:
                return
            ext = os.path.splitext(nome)[1].lower()
            mag = self.MAGIAS.get(ext)
            ent = entropia(dados)
            if mag and not any(dados.startswith(m) or (m == b'ftyp' and dados[4:8] == m) for m in mag) and ent >= 7.2:
                sinal = 'conteúdo cifrado em %s' % ext
            elif not mag and ent >= 7.9 and ext not in ('.gz', '.xz', '.bz2', '.zst', '.7z', '.rar', '.zip', '.jpg', '.png', '.mp4', '.mp3', '.webp',
                                                         '.pack', '.deb', '.rpm', '.iso', '.img', '.gpg', '.age', '.br', '.woff2', '.tgz', '.jar', '.apk', '.whl', '.so'):
                sinal = 'arquivo com conteúdo aleatório (%s)' % (ext or 'sem extensão')
        if not sinal:
            return
        t = time.time()
        jan = int(rc.get('CifragemSegundos') or 60)
        self.cifragem = [x for x in self.cifragem if t - x[0] <= jan]
        self.cifragem.append((t, caminho, sinal))
        forte = sinal.startswith('bilhete')
        if forte or len(self.cifragem) >= int(rc.get('CifragemLimite') or 6):
            exemplos = '; '.join('%s: %s' % (os.path.basename(c), s) for _, c, s in self.cifragem[-3:])
            self._ransom_disparar('%d arquivo(s) suspeitos em %ds (%s)' % (len(self.cifragem), jan, exemplos), os.path.dirname(caminho), rc)
            self.cifragem = []

    def _ransom_disparar(self, motivo, pasta, rc):
        ch = 'ransom'
        if time.time() - self.alertas_min.get(ch, 0) < 300:
            return
        self.alertas_min[ch] = time.time()
        acoes = []
        if rc.get('SuspenderProcesso'):
            for pid in processos_escrevendo_em(pasta):
                nome = nome_processo(pid)
                if nome in ('maisdetect', 'systemd', 'sshd', 'init') or pid in (1, os.getpid()):
                    continue
                try:
                    os.kill(pid, signal.SIGSTOP)
                    nova_acao('ProcessoSuspenso', '%s (PID %d)' % (nome, pid), 'Ransomware: ' + motivo[:150], {'Pid': pid, 'Processo': nome, 'Linha': linha_comando(pid)[:300]})
                    acoes.append('%s (PID %d) suspenso' % (nome, pid))
                except OSError:
                    pass
        self.ultima = iso_utc()
        alerta_protecao('Ransomware', 'Critico', 'Possível ransomware em %s: %s. %s.' % (pasta, motivo, ', '.join(acoes) or 'nenhum processo suspenso (pode ser pela rede, via Samba/NFS)'), ch)

    def escrever_pulso(self):
        while True:
            try:
                cfg = carregar_config()
                d = {'Estado': 'Rodando' if cfg.get('ProtecaoAutomatica') else 'Desligada', 'Pulso': iso_utc(), 'Versao': VERSAO,
                     'UltimaDeteccao': self.ultima, 'Modo': self.modo, 'Etapa': self.etapa, 'Erro': self.erro, 'Pid': os.getpid()}
                gravar_json(ARQ_SENTINELA, d)
                if FIREWALL.pendente:
                    FIREWALL.aplicar(cfg)
            except Exception as ex:
                log('[Erro] Pulso: %s' % ex)
            time.sleep(15)


def processos_escrevendo_em(pasta):
    """PIDs com arquivo aberto para escrita dentro da pasta (a resposta ao ransomware)."""
    res = set()
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            for fd in os.listdir('/proc/%s/fd' % pid):
                try:
                    alvo = os.readlink('/proc/%s/fd/%s' % (pid, fd))
                except OSError:
                    continue
                if alvo.startswith(pasta + '/'):
                    flags = ler_arquivo('/proc/%s/fdinfo/%s' % (pid, fd))
                    m = re.search(r'flags:\s*(\d+)', flags)
                    if m and int(m.group(1), 8) & 3:
                        res.add(int(pid))
                        break
        except OSError:
            continue
    return res


def entropia(dados):
    if not dados:
        return 0.0
    cont = [0] * 256
    for b in dados:
        cont[b] += 1
    n = float(len(dados))
    return -sum((c / n) * math.log(c / n, 2) for c in cont if c)


SENTINELA = Sentinela()


def status_protecao(cfg):
    sj = ler_json(ARQ_SENTINELA, {}) or {}
    rodando = False
    if sj.get('Pulso'):
        try:
            p = datetime.strptime(sj['Pulso'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
            rodando = sj.get('Estado') == 'Rodando' and (datetime.now(timezone.utc) - p).total_seconds() < 180
        except ValueError:
            pass
    listas = ler_json(ARQ_LISTAS, {}) or {}
    return {
        'Instalada': bool(cfg.get('ProtecaoAutomatica')),
        'BloqueiosAtivos': len(acoes_ativas('BloqueioIP')),
        'RedesListas': sum(len(v.get('Redes', [])) for v in listas.values()),
        'Listas': [{'Nome': k, 'Url': v.get('Url'), 'Atualizado': v.get('Atualizado'), 'Redes': len(v.get('Redes', [])), 'Erro': v.get('Erro', '')} for k, v in listas.items()],
        'Firewall': FIREWALL.detectar() or 'nenhum', 'FirewallErro': FIREWALL.erro, 'FirewallAtivo': FIREWALL.ativo() if cfg.get('ProtecaoAutomatica') else False,
        'Sentinela': {'Rodando': rodando, 'Pulso': sj.get('Pulso', ''), 'Versao': sj.get('Versao', ''), 'UltimaDeteccao': sj.get('UltimaDeteccao', ''),
                      'Modo': sj.get('Modo', ''), 'Erro': sj.get('Erro', '')},
    }


def ips_conectados():
    """Quem conversa com esta máquina: conexões de entrada + logins com sucesso (para sugerir a rede liberada)."""
    portas_esc = set(p for _, li, p, _, _, st, _ in sockets() if st == '0A')
    cont = {}
    for proto, li, lp, ri, rp, st, ino in sockets():
        if proto == 'tcp' and st == '01' and lp in portas_esc:
            cont.setdefault(ri, {'Ip': ri, 'Conexoes': 0, 'Logins': 0, 'Falhas': 0})['Conexoes'] += 1
    if existe('journalctl'):
        s = cmd(['journalctl', '--since', '-7d', '-q', '--no-pager', '-o', 'cat', '-g', 'Accepted (password|publickey)'], 60)[1]
    else:
        s = ler_arquivo('/var/log/auth.log') + ler_arquivo('/var/log/secure')
    for m in re.finditer(r'Accepted \S+ for \S+ from ([0-9a-fA-F:.]+)', s):
        cont.setdefault(m.group(1), {'Ip': m.group(1), 'Conexoes': 0, 'Logins': 0, 'Falhas': 0})['Logins'] += 1
    for ip, n in SENTINELA.top_ips(500):
        if ip in cont:
            cont[ip]['Falhas'] = n
    bloq = set(a['Alvo'] for a in acoes_ativas('BloqueioIP'))
    locais = ips_locais()
    res = []
    for ip, r in cont.items():
        o = ip_valido(ip)
        if not o or ip in locais or o.is_loopback:
            continue
        r['Privado'] = o.is_private
        r['Bloqueado'] = ip in bloq
        if r['Falhas'] > 0 or r['Bloqueado']:
            r['Classe'] = 'Suspeito'
        elif r['Logins'] > 0 and o.is_private:
            r['Classe'] = 'Recomendado'
        else:
            r['Classe'] = 'Confira'
        res.append(r)
    return sorted(res, key=lambda x: ({'Recomendado': 0, 'Confira': 1, 'Suspeito': 2}[x['Classe']], x['Ip']))


# ---------------------------------------------------------------------------
# Análise do ambiente de rede (só leitura, mesmo formato do Mais Detect para Windows).
# Descobre dispositivos, portas e serviços e testa configurações inseguras conhecidas.
# Não tenta senhas, exceto os acessos anônimos/padrão que qualquer auditoria testa (FTP anônimo, SNMP public).
# ---------------------------------------------------------------------------

PORTAS_CONHECIDAS = { 21: ("FTP", "Alerta"), 22: ("SSH", "OK"), 23: ("Telnet", "Critico"), 25: ("SMTP", "OK"), 53: ("DNS", "OK"), 80: ("HTTP", "OK"), 81: ("HTTP", "OK"), 88: ("Kerberos", "OK"), 102: ("Siemens S7", "Alerta"), 110: ("POP3", "OK"), 111: ("RPCbind (NFS)", "Alerta"), 135: ("RPC do Windows", "OK"), 139: ("NetBIOS", "OK"), 143: ("IMAP", "OK"), 389: ("LDAP", "OK"), 443: ("HTTPS", "OK"), 445: ("SMB (compartilhamento)", "OK"), 502: ("Modbus (industrial)", "Alerta"), 512: ("rexec", "Critico"), 513: ("rlogin", "Critico"), 514: ("rsh", "Critico"), 515: ("Impressão (LPD)", "OK"), 548: ("AFP (Apple)", "OK"), 554: ("RTSP (câmera)", "OK"), 587: ("SMTP", "OK"), 631: ("Impressão (IPP)", "OK"), 636: ("LDAPS", "OK"), 873: ("rsync", "Alerta"), 993: ("IMAPS", "OK"), 995: ("POP3S", "OK"), 1080: ("Proxy SOCKS", "Alerta"), 1433: ("SQL Server", "Alerta"), 1521: ("Oracle", "Alerta"), 1723: ("VPN PPTP", "Alerta"), 1883: ("MQTT", "Alerta"), 2049: ("NFS", "Alerta"), 2375: ("Docker sem TLS", "Critico"), 3306: ("MySQL/MariaDB", "Alerta"), 3389: ("Área de Trabalho Remota (RDP)", "OK"), 4899: ("Radmin", "Alerta"), 5000: ("HTTP/UPnP", "OK"), 5001: ("HTTPS", "OK"), 5432: ("PostgreSQL", "Alerta"), 5555: ("Depuração Android (ADB)", "Critico"), 5800: ("VNC web", "Alerta"), 5900: ("VNC", "Alerta"), 5901: ("VNC", "Alerta"), 5985: ("WinRM (HTTP)", "OK"), 5986: ("WinRM (HTTPS)", "OK"), 6000: ("X11", "Alerta"), 6379: ("Redis", "Alerta"), 7547: ("TR-069 (operadora)", "Alerta"), 8000: ("HTTP", "OK"), 8006: ("Proxmox", "OK"), 8008: ("HTTP", "OK"), 8080: ("HTTP", "OK"), 8081: ("HTTP", "OK"), 8291: ("MikroTik Winbox", "Alerta"), 8443: ("HTTPS", "OK"), 8888: ("HTTP", "OK"),  }
PORTAS_DESCOBERTA = [445, 135, 139, 80, 443, 22, 3389, 8080, 8443, 554, 9100, 53, 23, 21, 25, 5900, 5985, 1433, 3306, 5432, 1521, 515, 631, 8000, 8291, 37777, 62078]
PORTAS_WEB = [80, 81, 443, 5000, 5001, 8000, 8006, 8008, 8080, 8081, 8443, 8888, 9200, 9443, 10000, 5985, 4443, 10443, 9090, 3000, 8090, 7070, 8001]
PORTAS_TLS = [443, 5001, 8006, 8443, 9443, 4443, 10443, 5986, 636, 993, 995, 10000]
OUI_PEQUENA = {
    '00:0C:29': 'VMware', '00:50:56': 'VMware', '08:00:27': 'VirtualBox', '00:15:5D': 'Microsoft Hyper-V', '52:54:00': 'QEMU/KVM',
    '00:11:32': 'Synology', '24:5E:BE': 'QNAP', '4C:BD:8F': 'Hikvision', 'C0:56:E3': 'Hikvision', '44:19:B6': 'Hikvision', '3C:EF:8C': 'Dahua',
    '90:02:A9': 'Dahua', 'E4:24:6C': 'Dahua', '00:1F:54': 'Intelbras', '4C:5E:0C': 'MikroTik', 'E4:8D:8C': 'MikroTik', '74:4D:28': 'MikroTik',
    'B8:69:F4': 'MikroTik', '24:A4:3C': 'Ubiquiti', 'F0:9F:C2': 'Ubiquiti', '78:8A:20': 'Ubiquiti', '00:09:0F': 'Fortinet', '90:6C:AC': 'Fortinet',
    '00:1B:21': 'Intel', '3C:FD:FE': 'Intel', 'A4:BB:6D': 'Dell', 'F8:BC:12': 'Dell', '00:25:B5': 'Cisco', '00:1A:A0': 'Dell', '3C:D9:2B': 'HP',
    '9C:8E:99': 'HP', 'EC:B1:D7': 'HP', '00:21:5A': 'HP', '00:80:77': 'Brother', '00:1B:A9': 'Brother', '00:26:AB': 'Epson', '64:EB:8C': 'Epson',
    '00:00:48': 'Epson', '00:15:65': 'Yealink', '80:5E:C0': 'Yealink', '00:0B:82': 'Grandstream', 'C0:74:AD': 'Grandstream', 'B8:27:EB': 'Raspberry Pi',
    'DC:A6:32': 'Raspberry Pi', '50:C7:BF': 'TP-Link', 'EC:08:6B': 'TP-Link', '98:DA:C4': 'TP-Link', '00:1D:0F': 'TP-Link', 'F4:F2:6D': 'TP-Link',
    '00:05:CD': 'D-Link', '1C:7E:E5': 'D-Link', '00:E0:4C': 'Realtek', '18:FE:34': 'Espressif (IoT)', '24:0A:C4': 'Espressif (IoT)',
}


class RedeEstado(object):
    def __init__(self):
        self.rodando = False
        self.cancelar = False
        self.etapa = ''
        self.progresso = 0
        self.erro = ''
        self.inicio = ''
        self.fim = ''


REDE = RedeEstado()
ARQ_REDE = os.path.join(DIR_VAR, 'rede.json')


def redes_locais():
    res = []
    gw = ''
    for linha in ler_arquivo('/proc/net/route').splitlines()[1:]:
        c = linha.split()
        if len(c) > 3 and c[1] == '00000000' and int(c[3], 16) & 2:
            gw = socket.inet_ntoa(struct.pack('<I', int(c[2], 16)))
    dns = ' '.join(re.findall(r'^nameserver\s+(\S+)', ler_arquivo('/etc/resolv.conf'), re.M))
    _, s = cmd(['ip', '-o', '-4', 'addr', 'show'], 10)
    for linha in s.splitlines():
        m = re.search(r'^\d+:\s+(\S+)\s+inet\s+([0-9.]+)/(\d+)', linha)
        if not m or m.group(1) == 'lo':
            continue
        n = ipaddress.ip_network('%s/%s' % (m.group(2), m.group(3)), strict=False)
        res.append({'Interface': m.group(1), 'IP': m.group(2), 'Mascara': str(n.netmask), 'Prefixo': n.prefixlen, 'Rede': str(n),
                    'Gateway': gw if gw and ipaddress.ip_address(gw) in n else '', 'Dns': dns,
                    'MAC': ler_arquivo('/sys/class/net/%s/address' % m.group(1)).strip().upper()})
    return res


def faixas_sugeridas():
    res = []
    for r in redes_locais():
        n = ipaddress.ip_network(r['Rede'])
        if not n.is_private or n.network_address.is_loopback or str(n).startswith('169.254.') or str(n).startswith('172.17.'):
            continue
        if n.prefixlen > 30:
            n = ipaddress.ip_network(r['IP'] + '/24', strict=False)
        elif n.prefixlen < 20:
            n = ipaddress.ip_network(r['IP'] + '/22', strict=False)
        if str(n) not in res:
            res.append(str(n))
    # gateway e DNS em outra sub-rede privada (servidores do cliente): a /24 deles também
    extras = []
    for r in redes_locais():
        extras += [r.get('Gateway', '')] + (r.get('Dns') or '').split()
    for e in extras:
        try:
            ip = ipaddress.ip_address(e)
        except ValueError:
            continue
        if ip.version != 4 or not ip.is_private or ip.is_loopback or str(ip).startswith('172.17.'):
            continue
        if any(ip in ipaddress.ip_network(f) for f in res):
            continue
        f = str(ipaddress.ip_network(e + '/24', strict=False))
        if f not in res:
            res.append(f)
    return res


def _conectar(ip, porta, t=0.7):
    """'aberta', 'recusada' (o host existe) ou ''."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(t)
    try:
        s.connect((ip, porta))
        return 'aberta'
    except ConnectionRefusedError:
        return 'recusada'
    except (OSError, socket.timeout):
        return ''
    finally:
        s.close()


def _tcp(ip, porta, envia=None, ler=2048, t=3.0, tls=False):
    try:
        s = socket.create_connection((ip, porta), t)
        s.settimeout(t)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s)
        try:
            if envia:
                s.sendall(envia)
            dados = b''
            fim = time.time() + t
            while len(dados) < ler and time.time() < fim:
                b = s.recv(ler - len(dados))
                if not b:
                    break
                dados += b
                if envia is None or len(dados) >= 4:
                    break
            return dados
        finally:
            s.close()
    except (OSError, socket.timeout, ssl.SSLError):
        return None


def _banner(ip, porta):
    b = _tcp(ip, porta, None, 512, 3)
    return (b or b'').decode('latin-1', 'replace').strip()


def _http(ip, porta, tls):
    import http.client
    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection(ip, porta, timeout=4, context=ctx)
        else:
            c = http.client.HTTPConnection(ip, porta, timeout=4)
        c.request('GET', '/', headers={'User-Agent': 'MaisDetect-Analise/' + VERSAO, 'Host': ip})
        r = c.getresponse()
        corpo = r.read(65536).decode('utf-8', 'replace')
        cab = dict((k.lower(), v) for k, v in r.getheaders())
        c.close()
        tit = re.search(r'<title[^>]*>(.*?)</title>', corpo, re.I | re.S)
        return {'Status': r.status, 'Servidor': cab.get('server', ''), 'Titulo': (tit.group(1).strip()[:120] if tit else ''),
                'Autenticacao': cab.get('www-authenticate', ''), 'Corpo': corpo[:20000], 'Local': cab.get('location', '')}
    except Exception:
        return None


def _smb(ip):
    """SMB1 aceito? Dialeto SMB2/3 e se a assinatura é exigida."""
    r = {'Smb1': False, 'Respondeu': False, 'Dialeto': '', 'Assinatura': ''}
    cab1 = b'\xffSMB\x72' + b'\x00' * 4 + b'\x18' + b'\x53\xc8' + b'\x00' * 12 + b'\xff\xff' + b'\xfe\xff' + b'\x00\x00' + b'\x00\x00'
    dial = b'\x02NT LM 0.12\x00'
    corpo1 = b'\x00' + struct.pack('<H', len(dial)) + dial
    p1 = cab1 + corpo1
    d = _tcp(ip, 445, struct.pack('>I', len(p1)) + p1, 512, 3)
    # SMB1 só conta se o servidor aceitou o dialeto (status 0 e índice diferente de 0xFFFF)
    if d and len(d) > 4 + 35 and d[4:8] == b'\xffSMB' and d[9:13] == b'\x00\x00\x00\x00' and d[4 + 33:4 + 35] != b'\xff\xff':
        r['Smb1'] = True
    cab2 = b'\xfeSMB' + struct.pack('<HHIHHIIQIIQ16s', 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b'\x00' * 16)
    dialetos = [0x0202, 0x0210, 0x0300, 0x0302]
    corpo2 = struct.pack('<HHHHI16sQ', 36, len(dialetos), 1, 0, 0, uuid.uuid4().bytes, 0) + b''.join(struct.pack('<H', x) for x in dialetos)
    p2 = cab2 + corpo2
    d = _tcp(ip, 445, struct.pack('>I', len(p2)) + p2, 1024, 3)
    if d and len(d) > 4 + 64 + 6 and d[4:8] == b'\xfeSMB':
        modo, dialeto = struct.unpack_from('<HH', d, 4 + 64 + 2)
        r['Respondeu'] = True
        r['Dialeto'] = '%d.%d.%d' % (dialeto >> 8, (dialeto >> 4) & 0xF, dialeto & 0xF) if dialeto != 0x02FF else '2.?'
        r['Assinatura'] = 'Exigida' if modo & 2 else 'Não exigida'
    return r


def _rdp(ip):
    req = bytes.fromhex('030000130ee000000000000100080003000000')
    d = _tcp(ip, 3389, req, 64, 4)
    if not d or len(d) < 11:
        return ''
    if len(d) >= 19 and d[11] == 0x02:
        sel = struct.unpack_from('<I', d, 15)[0]
        return 'NLA' if sel & 2 else ('TLS' if sel == 1 else 'SemNLA')
    if len(d) >= 19 and d[11] == 0x03:
        cod = struct.unpack_from('<I', d, 15)[0]
        return 'NLA' if cod == 5 else 'SemNLA'
    return 'SemNegociacao'


def _vnc(ip, porta):
    try:
        s = socket.create_connection((ip, porta), 3)
        s.settimeout(3)
        try:
            v = s.recv(12)
            if not v.startswith(b'RFB '):
                return ''
            s.sendall(v)
            if v[4:11] == b'003.003':
                t = s.recv(4)
                return 'SemSenha' if len(t) == 4 and struct.unpack('>I', t)[0] == 1 else 'ComSenha'
            n = s.recv(1)
            if not n or n[0] == 0:
                return ''
            tipos = s.recv(n[0])
            return 'SemSenha' if 1 in bytearray(tipos) else 'ComSenha'
        finally:
            s.close()
    except (OSError, socket.timeout):
        return ''


def _ftp(ip):
    try:
        s = socket.create_connection((ip, 21), 4)
        s.settimeout(4)
        try:
            b = s.recv(512)
            if not b.startswith(b'220'):
                return ''
            s.sendall(b'USER anonymous\r\n')
            r = s.recv(512)
            if r.startswith(b'331'):
                s.sendall(b'PASS maisdetect@exemplo.com\r\n')
                r = s.recv(512)
            s.sendall(b'QUIT\r\n')
            return 'Anonimo' if r.startswith(b'230') else 'Senha'
        finally:
            s.close()
    except (OSError, socket.timeout):
        return ''


def _udp(ip, porta, dados, t=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(t)
    try:
        s.sendto(dados, (ip, porta))
        return s.recvfrom(4096)[0]
    except (OSError, socket.timeout):
        return None
    finally:
        s.close()


def _snmp(ip):
    pkt = bytes.fromhex('302902010104067075626c6963a01c0204') + os.urandom(4) + bytes.fromhex('020100020100300e300c06082b060102010101000500')
    d = _udp(ip, 161, pkt)
    if not d:
        return ''
    i = d.rfind(b'\x2b\x06\x01\x02\x01\x01\x01\x00')
    if i < 0:
        return 'respondeu'
    j = i + 8
    if j + 2 <= len(d) and d[j] == 0x04:
        n = d[j + 1]
        k = j + 2
        if n & 0x80:
            q = n & 0x7F
            n = int.from_bytes(d[k:k + q], 'big')
            k += q
        return d[k:k + n].decode('latin-1', 'replace').strip()[:150] or 'respondeu'
    return 'respondeu'


def _netbios(ip):
    pkt = os.urandom(2) + bytes.fromhex('00000001000000000000') + b'\x20' + b'CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' + b'\x00' + bytes.fromhex('00210001')
    d = _udp(ip, 137, pkt, 1.2)
    if not d or len(d) < 57:
        return None, None
    n = d[56]
    nome, grupo = '', ''
    for i in range(n):
        o = 57 + i * 18
        if o + 18 > len(d):
            break
        nm = d[o:o + 15].decode('latin-1', 'replace').strip()
        suf = d[o + 15]
        fl = struct.unpack('>H', d[o + 16:o + 18])[0]
        if suf == 0 and not fl & 0x8000 and not nome:
            nome = nm
        elif suf == 0 and fl & 0x8000 and not grupo:
            grupo = nm
    return nome, grupo


def _fabricante(mac):
    if not mac:
        return ''
    try:
        if int(mac[0:2], 16) & 2:
            return 'Endereço aleatório (celular/notebook)'
    except ValueError:
        return ''
    return OUI_PEQUENA.get(mac[:8].upper(), '')


def _tem(d, p):
    return p in d['Portas']


def _contem(tx, *palavras):
    tx = (tx or '').lower()
    return any(p in tx for p in palavras)


def _achar(d, cod, st, tit, det, rec, porta):
    d['Achados'].append({'Codigo': cod, 'Status': st, 'Titulo': tit, 'Detalhe': det, 'Recomendacao': rec, 'Porta': porta})


def _classificar(d, tx):
    if d['EstaMaquina']:
        return 'Esta máquina'
    if d['ControladorDominio'] or (_tem(d, 88) and _tem(d, 389) and _tem(d, 445)):
        d['ControladorDominio'] = True
        return 'Controlador de domínio'
    if _contem(tx, 'hikvision', 'dahua', 'intelbras', 'dvr', 'nvr', 'webcam', 'ip camera', 'ipcam', 'xmeye', 'camera') or _tem(d, 37777) or _tem(d, 34567) or (_tem(d, 554) and not _tem(d, 445)):
        return 'Câmera / DVR'
    if _contem(tx, 'laserjet', 'officejet', 'deskjet', 'printer', 'impressora', 'epson', 'brother', 'kyocera', 'ricoh', 'xerox', 'lexmark', 'canon', 'pantum') or _tem(d, 9100) or _tem(d, 515) or (_tem(d, 631) and not _tem(d, 22)):
        return 'Impressora'
    if _contem(tx, 'synology', 'diskstation', 'qnap', 'truenas', 'freenas'):
        return 'Armazenamento (NAS)'
    if _contem(tx, 'esxi', 'vmware esx', 'proxmox') or _tem(d, 8006):
        return 'Virtualização'
    if _contem(tx, 'idrac', 'integrated lights-out', ' ilo', 'ipmi', 'supermicro'):
        return 'Gerência de servidor (iDRAC/iLO)'
    if _contem(tx, 'mikrotik', 'routeros', 'ubiquiti', 'unifi', 'edgeos', 'fortigate', 'fortinet', 'pfsense', 'opnsense', 'sophos', 'sonicwall', 'tp-link', 'd-link', 'zyxel', 'huawei', 'cisco', 'aruba', 'router', 'roteador', 'switch', 'access point', 'openwrt', 'dd-wrt') or _tem(d, 8291):
        return 'Roteador / firewall' if d['Gateway'] else 'Equipamento de rede'
    if _contem(tx, 'grandstream', 'yealink', 'polycom', 'voip', 'asterisk', 'issabel', '3cx'):
        return 'Telefonia (VoIP)'
    if _tem(d, 62078):
        return 'Celular / tablet Apple'
    if _tem(d, 5555):
        return 'Android / TV box'
    if d['Gateway']:
        return 'Roteador / firewall'
    if not re.match(r'Windows(?! \(ou Samba)', d['SO']) and not _tem(d, 135) and _contem(tx, 'ubuntu', 'debian', 'samba', 'linux', 'centos', 'red hat', 'oracle linux', 'el7', 'el8', 'el9'):
        return 'Linux / Unix'
    if d['SO'].startswith('Windows') or _tem(d, 135) or (_tem(d, 445) and _tem(d, 139)):
        if _tem(d, 1433) or _tem(d, 53) or _tem(d, 80) or _tem(d, 443) or (_tem(d, 5985) and _tem(d, 3389)):
            return 'Servidor Windows'
        return 'Computador Windows'
    if _contem(tx, 'ubuntu', 'debian', 'centos', 'red hat', 'linux', 'openssh') or _tem(d, 22):
        return 'Linux / Unix'
    if _contem(d['Fabricante'], 'aleatório'):
        return 'Celular / notebook'
    if not d['Portas']:
        return 'Sem portas abertas'
    return 'Não identificado'

# =====================================================================================
# Análise profunda (cliente de análise): mesma do agente Windows. Mais portas, versão de
# cada serviço, falhas conhecidas por versão (CVE), TLS, SSH, web, SNMP, UPnP, mDNS, DNS,
# LDAP e SMB anônimos. Só leitura: não tenta senhas, não explora, não derruba serviço.
# =====================================================================================
PORTAS_ALTAS = [
    1025, 1026, 1027, 1028, 1029, 1030, 1080, 1099, 1158, 1194, 1214, 1241, 1311, 1352, 1414, 1433, 1434, 1494, 1521, 1583, 1604, 1720, 1723, 1741, 1755, 1801, 1830, 1883, 1900, 1911, 1962,
    2000, 2001, 2049, 2067, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2121, 2181, 2222, 2301, 2323, 2375, 2376, 2379, 2380, 2381, 2401, 2404, 2455, 2483, 2484, 2598, 2601, 2604, 2638,
    3000, 3001, 3005, 3050, 3071, 3128, 3260, 3268, 3269, 3283, 3299, 3306, 3310, 3333, 3351, 3389, 3478, 3480, 3500, 3632, 3689, 3690, 3780, 3784, 3790, 3872, 4000, 4022, 4040, 4063,
    4100, 4111, 4242, 4343, 4369, 4443, 4444, 4445, 4505, 4506, 4567, 4662, 4711, 4712, 4730, 4786, 4840, 4848, 4899, 4911, 5000, 5001, 5002, 5003, 5004, 5005, 5006, 5007, 5009, 5038, 5040,
    5050, 5051, 5060, 5061, 5080, 5087, 5093, 5101, 5190, 5200, 5222, 5269, 5280, 5353, 5357, 5400, 5405, 5432, 5433, 5480, 5500, 5544, 5555, 5560, 5601, 5631, 5632, 5666, 5672, 5683,
    5800, 5801, 5802, 5850, 5900, 5901, 5902, 5903, 5904, 5905, 5906, 5910, 5938, 5984, 5985, 5986, 5999, 6000, 6001, 6002, 6082, 6129, 6262, 6379, 6380, 6443, 6503, 6514, 6543, 6566,
    6580, 6646, 6666, 6667, 6668, 6669, 6697, 6789, 6881, 7000, 7001, 7002, 7003, 7070, 7071, 7080, 7100, 7144, 7145, 7181, 7199, 7210, 7270, 7443, 7474, 7547, 7548, 7676, 7777, 7778,
    8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010, 8020, 8031, 8042, 8060, 8069, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 8091, 8092, 8093,
    8094, 8095, 8096, 8097, 8098, 8099, 8100, 8112, 8123, 8139, 8140, 8161, 8180, 8181, 8200, 8222, 8243, 8280, 8291, 8300, 8333, 8334, 8383, 8400, 8443, 8444, 8500, 8530, 8531, 8545,
    8649, 8686, 8728, 8729, 8800, 8834, 8873, 8880, 8883, 8888, 8889, 8983, 8999, 9000, 9001, 9002, 9003, 9009, 9042, 9043, 9050, 9060, 9080, 9081, 9090, 9091, 9092, 9100, 9101, 9102,
    9160, 9200, 9300, 9390, 9418, 9443, 9500, 9530, 9600, 9800, 9876, 9898, 9981, 9999, 10000, 10001, 10050, 10051, 10080, 10161, 10243, 10250, 10255, 10443, 11211, 11371, 12345,
    13579, 15672, 16010, 16080, 16992, 16993, 17000, 18080, 18081, 18245, 19999, 20000, 20005, 20031, 21025, 22222, 23023, 25565, 27017, 27018, 28017, 30000, 31337, 32400, 32764,
    33060, 37215, 37777, 41794, 44818, 47808, 49152, 49153, 49154, 49155, 50000, 50050, 50070, 51106, 52869, 54321, 55442, 55443, 55553, 60000, 61613, 61616, 62078, 64738]
PORTAS_COM_TESTE = (21, 22, 23, 25, 135, 137, 139, 161, 445, 3389, 5900, 5901, 6379, 11211, 2375, 5555)


def portas_profundas():
    return sorted(set(list(range(1, 1025)) + list(PORTAS_CONHECIDAS.keys()) + PORTAS_ALTAS + [62078]))


def _imprimivel(b, n=140):
    if isinstance(b, bytes):
        b = b.decode('latin-1', 'replace')
    return re.sub(r'\s+', ' ', re.sub(r'[^\x20-\x7e]', ' ', b or '')).strip()[:n]


def _servico(d, porta, detalhe, nome=None):
    for s in d['Servicos']:
        if s['Porta'] == porta:
            if detalhe:
                s['Detalhe'] = (s['Detalhe'] + ' · ' + detalhe) if s.get('Detalhe') else detalhe
            if nome and (not s.get('Nome') or s['Nome'].startswith('Porta ')):
                s['Nome'] = nome
            return
    info = PORTAS_CONHECIDAS.get(porta)
    d['Servicos'].append({'Porta': porta, 'Nome': nome or (info[0] if info else 'Porta %d' % porta), 'Detalhe': detalhe or ''})


def _sondar(ip, p):
    """Conecta, espera o serviço falar; se ficar quieto manda GET. Devolve (texto, ehTls)."""
    try:
        s = socket.create_connection((ip, p), 1.0)
    except (OSError, socket.timeout):
        return '', False
    try:
        s.settimeout(1.8)
        try:
            b = s.recv(2048)
        except (OSError, socket.timeout):
            b = b''
        if not b:
            s.settimeout(2.5)
            try:
                s.sendall(('GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: MaisDetect/1.0\r\n\r\n' % ip).encode())
                b = s.recv(4096)
            except (OSError, socket.timeout):
                b = b''
        tls = len(b) > 2 and b[0] in (0x15, 0x16) and b[1] == 3
        return b.decode('latin-1', 'replace'), tls
    finally:
        s.close()


def _resumo_banner(b):
    if b.startswith('HTTP/'):
        st = re.match(r'HTTP/\d\.\d\s+(\d{3})', b)
        sv = re.search(r'(?im)^Server:\s*(.+?)\s*$', b)
        return 'HTTP' + (' ' + st.group(1) if st else '') + (' · ' + _imprimivel(sv.group(1), 80) if sv else '')
    return _imprimivel(b, 140)


def _versao_mysql(b):
    if len(b) > 6 and b[4] == '\x0a':
        f = b.find('\x00', 5)
        if f > 5:
            return b[5:f]
    return ''


def _versao_mssql(ip, p):
    dados = bytes([0x00, 0x00, 0x0B, 0x00, 0x06, 0x01, 0x00, 0x11, 0x00, 0x01, 0xFF, 9, 0, 0, 0, 0, 0, 2])
    pk = bytes([0x12, 0x01]) + struct.pack('>H', 8 + len(dados)) + b'\x00\x00\x01\x00' + dados
    r = _tcp(ip, p, pk, 512, 3)
    if not r or len(r) < 14 or r[0] != 4:
        return ''
    o = 8
    while o + 5 <= len(r) and r[o] != 0xFF:
        tok, off, ln = r[o], struct.unpack('>H', r[o + 1:o + 3])[0], struct.unpack('>H', r[o + 3:o + 5])[0]
        if tok == 0 and ln >= 6 and 8 + off + 4 <= len(r):
            return '%d.%d.%d' % (r[8 + off], r[9 + off], struct.unpack('>H', r[10 + off:12 + off])[0])
        o += 5
    return ''


# ---------------------------------------------------------------- TLS (ClientHello montado à mão)
CIFRAS_FORTES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xC009, 0xC013, 0xC00A, 0xC014, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D]
CIFRAS_FRACAS = [0x0004, 0x0005, 0xC011, 0xC007, 0x000A, 0xC012, 0x0016, 0x0013, 0x0003, 0x0006, 0x0008, 0x0014, 0x0011, 0x0001, 0x0002, 0x003B, 0x0018, 0x001B, 0x0009, 0x0015, 0x0012]


def _nome_cifra(c):
    if c in (0x0004, 0x0005, 0xC011, 0xC007, 0x0018):
        return 'RC4'
    if c in (0x000A, 0xC012, 0x0016, 0x0013, 0x001B):
        return '3DES'
    if c in (0x0003, 0x0006, 0x0008, 0x0014, 0x0011):
        return 'EXPORT (40 bits)'
    if c in (0x0009, 0x0015, 0x0012):
        return 'DES (56 bits)'
    if c in (0x0001, 0x0002, 0x003B):
        return 'NULL (sem criptografia)'
    return '0x%04X' % c


def _client_hello(versao, cifras):
    corpo = struct.pack('>H', versao) + os.urandom(32) + b'\x00' + struct.pack('>H', len(cifras) * 2) + b''.join(struct.pack('>H', c) for c in cifras) + b'\x01\x00'
    if versao >= 0x0301:
        ext = bytes.fromhex('000a00080006001d00170018' '000b00020100' '000d000e000c040105010601040302010203' 'ff01000100')
        corpo += struct.pack('>H', len(ext)) + ext
    hs = b'\x01' + struct.pack('>I', len(corpo))[1:] + corpo
    return b'\x16\x03' + (b'\x00' if versao == 0x0300 else b'\x01') + struct.pack('>H', len(hs)) + hs


def _tls_aceita(ip, p, versao, cifras):
    try:
        s = socket.create_connection((ip, p), 1.5)
    except (OSError, socket.timeout):
        return None
    try:
        s.settimeout(3)
        s.sendall(_client_hello(versao, cifras))
        b = b''
        fim = time.time() + 3
        while len(b) < 5 + 44 and time.time() < fim:
            x = s.recv(4096)
            if not x:
                break
            b += x
        if len(b) < 5 + 40 or b[0] != 0x16 or b[5] != 2:
            return None
        h = b[5:]
        v = struct.unpack('>H', h[4:6])[0]
        sl = h[38]
        if 39 + sl + 2 > len(h):
            return None
        return v, struct.unpack('>H', h[39 + sl:41 + sl])[0]
    except (OSError, socket.timeout):
        return None
    finally:
        s.close()


def _der_bits_rsa(der):
    i = der.find(bytes.fromhex('2a864886f70d010101'))
    if i < 0:
        return 0
    for k in range(i + 11, min(len(der) - 4, i + 40)):
        if der[k] == 0x02:
            ln = der[k + 1]
            o = k + 2
            if ln & 0x80:
                q = ln & 0x7F
                ln = int.from_bytes(der[o:o + q], 'big')
                o += q
            if ln > 60:
                if der[o] == 0:
                    ln -= 1
                return ln * 8
    return 0


def _der_algoritmo(der):
    oids = {'2a864886f70d010105': 'sha1RSA', '2a864886f70d010104': 'md5RSA', '2a8648ce3d040101': 'sha1ECDSA',
            '2a864886f70d01010b': 'sha256RSA', '2a864886f70d01010c': 'sha384RSA', '2a864886f70d01010d': 'sha512RSA',
            '2a8648ce3d040302': 'sha256ECDSA', '2a8648ce3d040303': 'sha384ECDSA'}
    # o último algoritmo de assinatura do certificado fica depois do tbsCertificate
    melhor, pos = '', -1
    for h, nome in oids.items():
        k = der.rfind(bytes.fromhex(h))
        if k > pos:
            melhor, pos = nome, k
    return melhor


def _certificado(ip, p):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers('ALL:@SECLEVEL=0')
        except ssl.SSLError:
            pass
        s = socket.create_connection((ip, p), 3)
        s.settimeout(4)
        t = ctx.wrap_socket(s)
        der = t.getpeercert(True)
        t.close()
    except Exception:
        return None
    if not der:
        return None
    info = {'Bits': _der_bits_rsa(der), 'Algoritmo': _der_algoritmo(der), 'Validade': None, 'Assunto': '', 'Autoassinado': False}
    try:
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.pem', delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            nome = f.name
        try:
            c = ssl._ssl._test_decode_cert(nome)
        finally:
            os.unlink(nome)
        info['Validade'] = datetime.strptime(c['notAfter'], '%b %d %H:%M:%S %Y %Z')
        assunto = dict(x[0] for x in c.get('subject', ()))
        info['Assunto'] = assunto.get('commonName', '')
        info['Autoassinado'] = c.get('subject') == c.get('issuer')
    except Exception:
        pass
    return info


def _analisar_tls(d, ip, p):
    nomes, antigos = [], []
    for v, nome in ((0x0300, 'SSL 3.0'), (0x0301, 'TLS 1.0'), (0x0302, 'TLS 1.1')):
        r = _tls_aceita(ip, p, v, CIFRAS_FORTES)
        if r and r[0] == v:
            antigos.append(nome)
    r = _tls_aceita(ip, p, 0x0303, CIFRAS_FORTES)
    tls12 = bool(r and r[0] == 0x0303)
    r = _tls_aceita(ip, p, 0x0303, CIFRAS_FRACAS) or _tls_aceita(ip, p, 0x0301, CIFRAS_FRACAS)
    fraca = _nome_cifra(r[1]) if r else ''
    if antigos:
        nomes.append('aceita ' + ', '.join(antigos))
    if tls12:
        nomes.append('TLS 1.2')
    if fraca:
        nomes.append('cifra fraca ' + fraca)
    if 'SSL 3.0' in antigos:
        _achar(d, 'TlsAntigo', 'Critico', 'SSL 3.0 aceito (porta %d)' % p, 'Protocolo quebrado (POODLE): o tráfego pode ser decifrado por quem está na rede.', 'Desligue SSL 3.0, TLS 1.0 e TLS 1.1 no serviço; deixe só TLS 1.2 e 1.3.', p)
    elif antigos:
        _achar(d, 'TlsAntigo', 'Alerta', '%s aceitos (porta %d)' % (' e '.join(antigos), p), 'Versões antigas de TLS, já proibidas pelo PCI e pelos navegadores (BEAST e outras falhas).', 'Desligue TLS 1.0 e 1.1 no serviço; deixe só TLS 1.2 e 1.3.', p)
    if fraca:
        _achar(d, 'CifraFraca', 'Alerta' if fraca.startswith('3DES') else 'Critico', 'Cifra fraca aceita: %s (porta %d)' % (fraca, p), 'A conexão pode ser decifrada (RC4, DES, EXPORT, NULL) ou atacada (3DES/SWEET32).', 'Desligue as cifras fracas no serviço ou no equipamento.', p)
    c = _certificado(ip, p)
    if c:
        val = c['Validade']
        nomes.append('certificado %s%s%s%s%s' % (c['Assunto'][:60], ' (autoassinado)' if c['Autoassinado'] else '', ', vence ' + val.strftime('%d/%m/%Y') if val else '',
                                                  ', RSA %d' % c['Bits'] if c['Bits'] else '', ', ' + c['Algoritmo'] if c['Algoritmo'] else ''))
        ja = any(a['Codigo'] == 'CertVencido' and a['Porta'] == p for a in d['Achados'])
        agora = datetime.now(timezone.utc).replace(tzinfo=None)
        if val and not ja and val < agora:
            _achar(d, 'CertVencido', 'Alerta', 'Certificado vencido na porta %d' % p, 'Venceu em %s.' % val.strftime('%d/%m/%Y'), 'Renove o certificado.', p)
        elif val and not ja and val < agora + timedelta(days=30):
            _achar(d, 'CertVencendo', 'Info', 'Certificado vence em menos de 30 dias (porta %d)' % p, 'Vence em %s.' % val.strftime('%d/%m/%Y'), 'Renove antes do vencimento.', p)
        if 0 < c['Bits'] < 2048:
            _achar(d, 'CertFraco', 'Alerta', 'Certificado com chave RSA de %d bits (porta %d)' % (c['Bits'], p), 'Chaves menores que 2048 bits são consideradas quebráveis.', 'Gere um certificado novo com RSA 2048+ ou ECDSA.', p)
        if c['Algoritmo'].startswith(('sha1', 'md5')):
            _achar(d, 'CertFraco', 'Alerta', 'Certificado assinado com %s (porta %d)' % (c['Algoritmo'], p), 'MD5 e SHA-1 permitem falsificar certificados.', 'Gere um certificado novo assinado com SHA-256.', p)
        if c['Autoassinado']:
            _achar(d, 'CertAutoassinado', 'Info', 'Certificado autoassinado (porta %d)' % p, 'Os usuários se acostumam a aceitar o aviso do navegador, o que facilita ataque de intermediário.', 'Use certificado da sua CA interna ou de uma CA pública.', p)
    if nomes:
        _servico(d, p, 'TLS: ' + ', '.join(nomes))


# ---------------------------------------------------------------- SSH: algoritmos (KEXINIT do servidor)
def _analisar_ssh(d, ip, p):
    try:
        s = socket.create_connection((ip, p), 2)
    except (OSError, socket.timeout):
        return
    try:
        s.settimeout(3)
        b = b''
        while b'\n' not in b and len(b) < 2048:
            x = s.recv(256)
            if not x:
                return
            b += x
        if b'SSH-' not in b:
            return
        s.sendall(b'SSH-2.0-MaisDetect_1.0\r\n')
        resto = b[b.index(b'\n') + 1:]
        fim = time.time() + 4
        while len(resto) < 5 and time.time() < fim:
            resto += s.recv(4096)
        ln = struct.unpack('>I', resto[:4])[0]
        if ln < 20 or ln > 65536:
            return
        while len(resto) < 4 + ln and time.time() < fim:
            x = s.recv(65536)
            if not x:
                break
            resto += x
        pay = resto[5:4 + ln]
        if len(pay) < 17 or pay[0] != 20:
            return
        o, listas = 17, []
        for _ in range(10):
            if o + 4 > len(pay):
                break
            l = struct.unpack('>I', pay[o:o + 4])[0]
            o += 4
            listas.append(pay[o:o + l].decode('ascii', 'replace'))
            o += l
        if len(listas) < 6:
            return
        kex, chave, enc, mac = listas[0], listas[1], listas[2] + ',' + listas[3], listas[4] + ',' + listas[5]
        fracos = []
        for a in kex.split(','):
            if a in ('diffie-hellman-group1-sha1', 'diffie-hellman-group-exchange-sha1', 'rsa1024-sha1'):
                fracos.append(a)
        for a in enc.split(','):
            if (a.startswith('arcfour') or a in ('3des-cbc', 'blowfish-cbc', 'cast128-cbc', 'des-cbc', 'none') or a.endswith('-cbc')) and a not in fracos:
                fracos.append(a)
        for a in mac.split(','):
            if (a.startswith('hmac-md5') or a in ('hmac-sha1-96', 'umac-32@openssh.com', 'none')) and a not in fracos:
                fracos.append(a)
        if 'ssh-dss' in chave.split(','):
            fracos.append('ssh-dss')
        _servico(d, p, 'SSH: kex %s, %d cifras' % (kex.split(',')[0][:40], len(listas[2].split(','))))
        if fracos:
            grave = any(a.startswith('arcfour') or a in ('none', 'des-cbc', 'diffie-hellman-group1-sha1') for a in fracos)
            _achar(d, 'SshFraco', 'Critico' if grave else 'Alerta', 'SSH aceita algoritmos fracos (porta %d)' % p, 'Aceita: %s.' % ', '.join(fracos)[:300],
                   'Remova esses algoritmos da configuração do SSH (KexAlgorithms, Ciphers, MACs) ou atualize o equipamento.', p)
        if ('chacha20-poly1305@openssh.com' in enc or '-etm@openssh.com' in mac) and 'kex-strict-s-v00@openssh.com' not in kex:
            _achar(d, 'SshTerrapin', 'Alerta', 'SSH vulnerável ao Terrapin (CVE-2023-48795) (porta %d)' % p,
                   "O servidor oferece ChaCha20-Poly1305 ou MAC -etm sem a contramedida 'strict kex'. Um atacante no meio pode rebaixar a segurança da sessão.",
                   'Atualize o OpenSSH (9.6+) ou o equipamento, ou desative chacha20-poly1305 e os MACs -etm.', p)
    except (OSError, socket.timeout, struct.error, IndexError):
        pass
    finally:
        s.close()


# ---------------------------------------------------------------- HTTP: arquivos e painéis expostos (só GET)
CAMINHOS_HTTP = [
    ('/.git/HEAD', r'^ref: refs/', 'Critico', 'Repositório .git exposto', 'Qualquer um baixa o código-fonte do site (e muitas vezes senhas que estão nele).', 'Bloqueie o acesso à pasta .git no servidor web e remova-a da pasta publicada.'),
    ('/.env', r'(?m)^(APP_KEY|DB_PASSWORD|DB_HOST|SECRET|AWS_|MAIL_PASSWORD)\w*=', 'Critico', 'Arquivo .env exposto', 'O arquivo de configuração com senhas do banco e chaves está aberto na web.', 'Remova o .env da pasta publicada e troque todas as senhas e chaves que estavam nele.'),
    ('/server-status', r'Apache Server Status', 'Alerta', 'Página server-status do Apache aberta', 'Mostra endereços, URLs acessadas e clientes conectados.', 'Restrinja /server-status a 127.0.0.1 (Require local).'),
    ('/phpinfo.php', r'(?i)<title>phpinfo\(\)|PHP Version \d', 'Alerta', 'phpinfo() exposto', 'Mostra versões, caminhos e variáveis do servidor.', 'Apague o arquivo phpinfo.php.'),
    ('/info.php', r'(?i)<title>phpinfo\(\)|PHP Version \d', 'Alerta', 'phpinfo() exposto', 'Mostra versões, caminhos e variáveis do servidor.', 'Apague o arquivo info.php.'),
    ('/phpmyadmin/', r'(?i)phpMyAdmin', 'Alerta', 'phpMyAdmin acessível', 'Tela de administração do banco aberta para toda a rede, alvo frequente de força bruta.', 'Restrinja por IP ou VPN, ou remova se não usa.'),
    ('/manager/html', r'(?i)Tomcat Manager|tomcat-users', 'Alerta', 'Gerenciador do Tomcat acessível', 'Com a senha (muitas vezes padrão), permite instalar aplicações e controlar o servidor.', 'Restrinja o /manager ao IP do administrador (RemoteAddrValve) ou desinstale.'),
    ('/actuator/env', r'propertySources|activeProfiles', 'Critico', 'Spring Boot Actuator exposto', 'Mostra variáveis de ambiente e configuração da aplicação, inclusive senhas.', 'Desligue os endpoints do actuator ou proteja com autenticação.'),
    ('/console', r'Werkzeug (powered )?Debugger|__debugger__', 'Critico', 'Console de depuração do Werkzeug aberto', 'Permite executar código no servidor.', 'Desligue o modo debug da aplicação Flask/Werkzeug em produção.'),
    ('/jmx-console/', r'(?i)JMX Agent View|jboss', 'Critico', 'JMX Console do JBoss aberto', 'Permite controlar o servidor de aplicação.', 'Proteja ou remova o jmx-console.'),
    ('/wp-login.php', r'(?i)wp-submit|wordpress', 'Info', 'WordPress encontrado', 'Site WordPress: mantenha núcleo, temas e plugins atualizados.', 'Atualize o WordPress e limite o acesso ao wp-login.'),
    ('/solr/admin/info/system', r'solr_home|lucene-spec-version', 'Alerta', 'Painel do Apache Solr sem senha', 'Permite ler e alterar índices.', 'Ative autenticação no Solr e restrinja a porta.'),
    ('/api/v1/namespaces', r'"kind"\s*:\s*"NamespaceList"', 'Critico', 'API do Kubernetes sem autenticação', 'Quem acessa controla o cluster.', 'Desligue o acesso anônimo à API do Kubernetes.'),
    ('/.svn/entries', r'^\d+\s*$|svn:', 'Alerta', 'Pasta .svn exposta', 'Permite baixar o código-fonte do site.', 'Bloqueie o acesso à pasta .svn.'),
    ('/backup.zip', r'^PK', 'Critico', 'Backup .zip publicado na web', 'Arquivo de backup acessível sem senha.', 'Remova o arquivo da pasta publicada.'),
]


def _http_caminho(ip, p, tls, caminho):
    try:
        s = socket.create_connection((ip, p), 2)
        s.settimeout(4)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers('ALL:@SECLEVEL=0')
            except ssl.SSLError:
                pass
            s = ctx.wrap_socket(s)
        try:
            s.sendall(('GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: MaisDetect/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n' % (caminho, ip if p in (80, 443) else '%s:%d' % (ip, p))).encode())
            b = b''
            fim = time.time() + 4
            while len(b) < 32768 and time.time() < fim:
                x = s.recv(8192)
                if not x:
                    break
                b += x
        finally:
            s.close()
    except (OSError, socket.timeout, ssl.SSLError):
        return None
    t = b.decode('latin-1', 'replace')
    i = t.find('\r\n\r\n')
    cab, corpo = (t[:i], t[i + 4:]) if i >= 0 else (t, '')
    m = re.match(r'HTTP/\d\.\d\s+(\d{3})', cab)
    if not m:
        return None
    return {'Status': int(m.group(1)), 'Cab': cab, 'Corpo': corpo}


def _web_profundo(d, ip, p, tls, textos):
    raiz = _http_caminho(ip, p, tls, '/')
    if raiz:
        extra = []
        for h in ('X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version', 'X-Generator', 'X-Jenkins', 'X-OWA-Version', 'X-Drupal-Cache', 'MicrosoftSharePointTeamServices'):
            m = re.search(r'(?im)^' + h + r':\s*(.+?)\s*$', raiz['Cab'])
            if m:
                extra.append('%s: %s' % (h, m.group(1)[:60]))
        sv = re.search(r'(?im)^Server:\s*(.+?)\s*$', raiz['Cab'])
        if sv and not any(s['Porta'] == p and sv.group(1) in (s.get('Detalhe') or '') for s in d['Servicos']):
            extra.insert(0, sv.group(1)[:100])
        if extra:
            _servico(d, p, ', '.join(extra))
        textos.append(raiz['Cab'])
        if re.search(r'(?i)<title>\s*Index of /', raiz['Corpo']):
            _achar(d, 'ListagemDiretorio', 'Alerta', 'Listagem de diretório ligada (porta %d)' % p, 'Qualquer um navega pelos arquivos publicados.', 'Desligue a listagem (Options -Indexes / directoryBrowse).', p)
    nada = _http_caminho(ip, p, tls, '/maisdetect-%s.txt' % uuid.uuid4().hex[:8])
    tam_nada = len(nada['Corpo']) if nada and nada['Status'] == 200 else -1
    for cam, assin, st, tit, det, rec in CAMINHOS_HTTP:
        if REDE.cancelar:
            return
        h = _http_caminho(ip, p, tls, cam)
        if not h or (h['Status'] >= 400 and h['Status'] != 401):
            continue
        if tam_nada >= 0 and h['Status'] == 200 and abs(len(h['Corpo']) - tam_nada) < 8:
            continue
        alvo = h['Corpo'] + ('\n' + h['Cab'] if cam == '/manager/html' else '')
        if re.search(assin, alvo):
            _achar(d, 'WebExposto', st, '%s (porta %d%s)' % (tit, p, cam), det, rec, p)


# ---------------------------------------------------------------- versões com falhas conhecidas
def _ver(s):
    m = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', s or '')
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def _menor(v, *alvo):
    return v is not None and tuple(v) < tuple(alvo)


def _cve(d, st, tit, det, rec, porta):
    if not any(a['Titulo'] == tit for a in d['Achados']):
        _achar(d, 'VersaoVulneravel', st, tit, det, rec, porta)


def _versoes(d):
    for sv in d['Servicos']:
        t, p = sv.get('Detalhe') or '', sv['Porta']
        if re.search(r'vsFTPd 2\.3\.4', t):
            _cve(d, 'Critico', 'vsftpd 2.3.4 com backdoor (CVE-2011-2523)', 'Essa versão foi distribuída com uma porta dos fundos que abre acesso de administrador.', 'Substitua o vsftpd imediatamente e verifique o servidor.', p)
        if re.search(r'ProFTPD 1\.3\.3c', t):
            _cve(d, 'Critico', 'ProFTPD 1.3.3c com backdoor', 'Versão distribuída com porta dos fundos.', 'Atualize o ProFTPD e verifique o servidor.', p)
        else:
            m = re.search(r'ProFTPD (1\.\d+\.\d+)', t)
            if m and _menor(_ver(m.group(1)), 1, 3, 6):
                _cve(d, 'Critico', 'ProFTPD %s vulnerável (mod_copy, CVE-2015-3306)' % m.group(1), 'Permite copiar arquivos no servidor sem login.', 'Atualize o ProFTPD.', p)
        m = re.search(r'OpenSSH[_-](\d+\.\d+)(p\d+)?', t)
        if m:
            v = _ver(m.group(1))
            afetada = v is not None and ((not _menor(v, 8, 5, 0) and _menor(v, 9, 8, 0)) or _menor(v, 4, 4, 0)) and not _contem(t, 'windows')
            mu, mu2, md = re.search(r'(?i)3ubuntu13\.(\d+)', t), re.search(r'(?i)3ubuntu0\.(\d+)', t), re.search(r'(?i)deb12u(\d+)', t)
            corrigida = (mu and int(mu.group(1)) >= 3) or (mu2 and m.group(1) == '8.9' and int(mu2.group(1)) >= 10) or (md and int(md.group(1)) >= 3)
            distro = _contem(t, 'ubuntu', 'debian', 'deb1', 'el8', 'el9', 'rhel', 'fedora', 'suse')
            if afetada and not corrigida and not distro:
                _cve(d, 'Critico', 'OpenSSH %s vulnerável ao regreSSHion (CVE-2024-6387)' % m.group(1), 'Execução remota de código como root em Linux com glibc, sem senha.', 'Atualize o OpenSSH (9.8p1+ ou pacote corrigido da distribuição). Enquanto isso, LoginGraceTime 0 reduz o risco.', p)
            elif afetada and not corrigida:
                _cve(d, 'Alerta', 'OpenSSH %s na faixa do regreSSHion (CVE-2024-6387)' % m.group(1), 'A versão é afetada; a distribuição pode já ter corrigido no pacote sem mudar o número.', 'Confirme que o pacote openssh-server está atualizado (apt/yum update).', p)
            elif v is not None and _menor(v, 7, 4, 0):
                _cve(d, 'Alerta', 'OpenSSH %s desatualizado' % m.group(1), 'Versão com várias falhas conhecidas (enumeração de usuários e outras).', 'Atualize o sistema.', p)
        m = re.search(r'Apache/(2\.\d+\.\d+)', t)
        if m:
            v = _ver(m.group(1))
            if m.group(1) in ('2.4.49', '2.4.50'):
                _cve(d, 'Critico', 'Apache %s com path traversal (CVE-2021-41773/42013)' % m.group(1), 'Permite ler arquivos do servidor e, com CGI, executar comandos.', 'Atualize o Apache imediatamente.', p)
            elif _menor(v, 2, 4, 0):
                _cve(d, 'Critico', 'Apache %s sem suporte' % m.group(1), 'Versão abandonada, com falhas sem correção.', 'Atualize para o Apache 2.4 atual.', p)
            elif _menor(v, 2, 4, 56):
                _cve(d, 'Alerta', 'Apache %s desatualizado (CVE-2023-25690 e outras)' % m.group(1), 'Versões anteriores à 2.4.56 têm falhas de request smuggling e outras.', 'Atualize o Apache.', p)
        m = re.search(r'nginx/(\d+\.\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 1, 21, 0):
            _cve(d, 'Alerta', 'nginx %s desatualizado (CVE-2021-23017)' % m.group(1), 'Falha no resolver DNS do nginx e outras corrigidas depois.', 'Atualize o nginx.', p)
        m = re.search(r'Microsoft-IIS/(\d+\.\d+)', t)
        if m:
            v = _ver(m.group(1))
            if _menor(v, 7, 0, 0):
                _cve(d, 'Critico', 'IIS %s sem suporte (CVE-2017-7269 e outras)' % m.group(1), 'Windows 2003 ou anterior, com falhas exploradas na internet.', 'Migre o site para um servidor atual.', p)
            elif _menor(v, 8, 0, 0):
                _cve(d, 'Alerta', 'IIS %s (Windows 2008) sem suporte' % m.group(1), 'Sistema sem atualizações de segurança.', 'Migre para um Windows Server com suporte.', p)
        m = re.search(r'PHP/(\d+\.\d+\.\d+)', t)
        if m:
            v = _ver(m.group(1))
            if _menor(v, 8, 1, 0):
                _cve(d, 'Alerta', 'PHP %s sem suporte' % m.group(1), 'Versão sem correções de segurança.', 'Atualize o PHP para uma versão com suporte.', p)
            if ((v[:2] == (8, 1) and v[2] < 29) or (v[:2] == (8, 2) and v[2] < 20) or (v[:2] == (8, 3) and v[2] < 8) or _menor(v, 8, 1, 0)) and _contem(t, 'win', 'iis'):
                _cve(d, 'Critico', 'PHP %s no Windows (CVE-2024-4577)' % m.group(1), 'Com PHP-CGI no Windows permite executar comandos sem senha.', 'Atualize o PHP (8.1.29, 8.2.20, 8.3.8 ou mais novo).', p)
        m = re.search(r'OpenSSL/(1\.0\.1)([a-f])?\b', t)
        if m:
            _cve(d, 'Critico', 'OpenSSL %s%s (Heartbleed, CVE-2014-0160)' % (m.group(1), m.group(2) or ''), 'Permite ler a memória do servidor (senhas, chaves).', 'Atualize o OpenSSL e troque os certificados.', p)
        else:
            m = re.search(r'OpenSSL/(0\.9\.\d+|1\.0\.\d)', t)
            if m:
                _cve(d, 'Alerta', 'OpenSSL %s sem suporte' % m.group(1), 'Biblioteca de criptografia antiga.', 'Atualize o sistema.', p)
        m = re.search(r'Exim (\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 4, 92, 0):
            _cve(d, 'Critico', 'Exim %s vulnerável (CVE-2019-10149)' % m.group(1), 'Execução remota de comandos pelo e-mail.', 'Atualize o Exim.', p)
        m = re.search(r'RomPager/(\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 4, 34, 0):
            _cve(d, 'Critico', 'RomPager %s (Misfortune Cookie, CVE-2014-9222)' % m.group(1), 'Roteadores com esse servidor web podem ser tomados sem senha.', 'Atualize o firmware ou troque o equipamento.', p)
        if _contem(t, 'uc-httpd'):
            _cve(d, 'Critico', 'DVR com servidor uc-httpd (XMEye)', 'Família de DVRs com falhas conhecidas de acesso sem senha e senhas padrão (CVE-2017-7577 e outras).', 'Atualize o firmware, troque a senha, desative a nuvem P2P e isole as câmeras.', p)
        if _contem(t, 'goahead-webs'):
            _cve(d, 'Alerta', 'Servidor web GoAhead (câmeras/roteadores)', 'Versões antigas têm execução remota de código (CVE-2017-17562).', 'Atualize o firmware do aparelho.', p)
        if re.search(r'Boa/0\.9', t):
            _cve(d, 'Alerta', 'Servidor web Boa 0.9 (abandonado)', 'Projeto sem manutenção desde 2005, comum em câmeras e roteadores velhos.', 'Atualize o firmware ou troque o aparelho.', p)
        m = re.search(r'MiniServ/(\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 1, 920, 0):
            _cve(d, 'Critico', 'Webmin %s vulnerável (CVE-2019-15107)' % m.group(1), 'Execução remota de comandos sem senha.', 'Atualize o Webmin.', p)
        m = re.search(r'X-Jenkins: (\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 2, 442, 0):
            _cve(d, 'Critico', 'Jenkins %s vulnerável (CVE-2024-23897)' % m.group(1), 'Permite ler arquivos do servidor, inclusive segredos.', 'Atualize o Jenkins (2.442+ ou LTS 2.426.3+).', p)
        m = re.search(r'X-OWA-Version: (\d+)\.(\d+)', t)
        if m:
            ma, mi = int(m.group(1)), int(m.group(2))
            if ma < 15 or (ma == 15 and mi == 0):
                _cve(d, 'Critico', 'Exchange sem suporte (versão %d.%d)' % (ma, mi), 'Exchange 2013 ou anterior: sem correções e com falhas exploradas (ProxyLogon/ProxyShell).', 'Migre para Exchange suportado ou Microsoft 365.', p)
            else:
                _cve(d, 'Info', 'Exchange %d.%d na rede' % (ma, mi), 'Servidor Exchange local: alvo frequente (ProxyLogon, ProxyShell, ProxyNotShell).', 'Mantenha as atualizações cumulativas em dia e o OWA fora da internet se possível.', p)
        m = re.search(r'MySQL ((\d+)\.(\d+)\.(\d+))', t)
        if m and _menor(_ver(m.group(1)), 8, 0, 0):
            _cve(d, 'Alerta', 'MySQL %s sem suporte' % m.group(1), 'As versões 5.x não recebem mais correções.', 'Atualize para MySQL 8 ou MariaDB com suporte.', p)
        m = re.search(r'SQL Server (\d+)\.', t)
        if m:
            ma = int(m.group(1))
            nome = '2008' if ma <= 10 else {11: '2012', 12: '2014', 13: '2016'}.get(ma, '')
            if nome:
                _cve(d, 'Critico' if ma <= 11 else 'Alerta', 'SQL Server %s sem suporte' % nome, 'Sem correções de segurança da Microsoft.', 'Migre para SQL Server 2019/2022.', p)
        m = re.search(r'(?i)Apache Tomcat/(\d+\.\d+\.\d+)', t)
        if m:
            v = _ver(m.group(1))
            if _tem(d, 8009) and (_menor(v, 7, 0, 100) or (v[0] == 8 and _menor(v, 8, 5, 51)) or (v[0] == 9 and _menor(v, 9, 0, 31))):
                _cve(d, 'Critico', 'Tomcat %s com AJP aberto (Ghostcat, CVE-2020-1938)' % m.group(1), 'Permite ler arquivos da aplicação e, em alguns casos, executar código.', 'Atualize o Tomcat e desligue o conector AJP (porta 8009) se não usa.', 8009)
            elif v[0] < 9:
                _cve(d, 'Alerta', 'Tomcat %s sem suporte' % m.group(1), 'Versões 8.5 e anteriores não recebem correções.', 'Atualize para Tomcat 10/11.', p)
        m = re.search(r'(?i)miniupnpd/(\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 1, 4, 0):
            _cve(d, 'Critico', 'MiniUPnPd %s vulnerável (CVE-2013-0230)' % m.group(1), 'Execução remota de código no roteador.', 'Atualize o firmware do roteador e desligue o UPnP.', p)
        m = re.search(r'(?i)Portable SDK for UPnP devices/1\.6\.(\d+)', t)
        if m and int(m.group(1)) < 18:
            _cve(d, 'Critico', 'libupnp 1.6.%s vulnerável (CVE-2012-5958)' % m.group(1), 'Execução remota de código pelo UPnP.', 'Atualize o firmware do aparelho e desligue o UPnP.', p)
        m = re.search(r'(?i)Samba (\d+\.\d+\.\d+)', t)
        if m:
            v = _ver(m.group(1))
            if not _menor(v, 3, 5, 0) and _menor(v, 4, 6, 4):
                _cve(d, 'Critico', 'Samba %s vulnerável (SambaCry, CVE-2017-7494)' % m.group(1), 'Execução remota de código por compartilhamento gravável.', 'Atualize o Samba.', p)
        m = re.search(r'BIND (9\.\d+\.\d+)', t)
        if m and _menor(_ver(m.group(1)), 9, 16, 0):
            _cve(d, 'Alerta', 'BIND %s sem suporte' % m.group(1), 'Servidor DNS antigo com falhas conhecidas.', 'Atualize o BIND.', p)


# ---------------------------------------------------------------- BER (LDAP e SNMP)
def _tlv(tag, v):
    n = len(v)
    if n < 128:
        ln = bytes([n])
    elif n < 256:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, n >> 8, n & 255])
    return bytes([tag]) + ln + v


def _ler_tlv(b, o):
    if o + 2 > len(b):
        return None
    tag, ln = b[o], b[o + 1]
    o += 2
    if ln & 0x80:
        q = ln & 0x7F
        if q > 3 or o + q > len(b):
            return None
        ln = int.from_bytes(b[o:o + q], 'big')
        o += q
    if o + ln > len(b):
        return None
    return tag, o, ln, o + ln


def _ber_int(n):
    return _tlv(0x02, bytes([n]) if n < 128 else struct.pack('>H', n))


def _pedido_ldap(i, base, escopo, limite, atributos):
    at = b''.join(_tlv(0x04, a.encode()) for a in atributos)
    busca = _tlv(0x63, _tlv(0x04, base.encode()) + _tlv(0x0A, bytes([escopo])) + _tlv(0x0A, b'\x00') + _ber_int(limite) + _ber_int(10) + _tlv(0x01, b'\x00') + _tlv(0x87, b'objectClass') + _tlv(0x30, at))
    return _tlv(0x30, _ber_int(i) + busca)


def _ler_ldap(s):
    attrs, entradas = {}, 0
    buf = b''
    fim = time.time() + 5
    while time.time() < fim:
        while True:
            t = _ler_tlv(buf, 0)
            if not t:
                break
            tag, ini, ln, prox = t
            msg, buf = buf[ini:prox], buf[prox:]
            x = _ler_tlv(msg, 0)
            if not x:
                continue
            y = _ler_tlv(msg, x[3])
            if not y:
                continue
            if y[0] == 0x64:
                entradas += 1
                o = y[1]
                dn = _ler_tlv(msg, o)
                lista = _ler_tlv(msg, dn[3]) if dn else None
                if lista and lista[0] == 0x30:
                    o = lista[1]
                    while o < lista[3]:
                        pa = _ler_tlv(msg, o)
                        if not pa:
                            break
                        o = pa[3]
                        nm = _ler_tlv(msg, pa[1])
                        vs = _ler_tlv(msg, nm[3]) if nm else None
                        if not nm or not vs:
                            continue
                        vals, o2 = [], vs[1]
                        while o2 < vs[3]:
                            v = _ler_tlv(msg, o2)
                            if not v:
                                break
                            vals.append(msg[v[1]:v[3]].decode('utf-8', 'replace'))
                            o2 = v[3]
                        attrs[msg[nm[1]:nm[3]].decode('utf-8', 'replace').lower()] = vals
            elif y[0] == 0x65:
                return attrs, entradas
        try:
            x = s.recv(65536)
        except (OSError, socket.timeout):
            break
        if not x:
            break
        buf += x
    return attrs, entradas


NIVEIS_AD = ['2000', '2003 misto', '2003', '2008', '2008 R2', '2012', '2012 R2', '2016', '2016', '2016', '2025']


def _ldap(d, ip):
    try:
        s = socket.create_connection((ip, 389), 2)
    except (OSError, socket.timeout):
        return
    try:
        s.settimeout(4)
        s.sendall(_pedido_ldap(1, '', 0, 0, ['defaultNamingContext', 'namingContexts', 'dnsHostName', 'domainFunctionality', 'forestFunctionality', 'domainControllerFunctionality', 'supportedLDAPVersion', 'vendorName', 'vendorVersion']))
        r, ent = _ler_ldap(s)
        if not ent:
            return
        base = (r.get('defaultnamingcontext') or r.get('namingcontexts') or [''])[0]
        det = []
        if base:
            det.append('base ' + base[:80])
        if r.get('dnshostname'):
            det.append(r['dnshostname'][0][:60])
            if not d['Nome']:
                d['Nome'] = r['dnshostname'][0]
        nivel = -1
        try:
            nivel = int((r.get('domainfunctionality') or ['-1'])[0])
        except ValueError:
            pass
        if 0 <= nivel < len(NIVEIS_AD):
            det.append('nível funcional do domínio ' + NIVEIS_AD[nivel])
            d['ControladorDominio'] = True
        if r.get('vendorname'):
            det.append(r['vendorname'][0][:40])
        _servico(d, 389, 'LDAP: ' + ', '.join(det), 'LDAP')
        if 0 <= nivel <= 4:
            _achar(d, 'AdAntigo', 'Alerta', 'Domínio com nível funcional ' + NIVEIS_AD[nivel], 'Nível funcional antigo impede proteções do AD (Protected Users, Kerberos AES obrigatório, políticas de autenticação).', 'Depois de aposentar controladores antigos, eleve o nível funcional do domínio e da floresta.', 389)
        if base:
            s.sendall(_pedido_ldap(2, base, 2, 5, ['cn']))
            _, ent2 = _ler_ldap(s)
            if ent2:
                _achar(d, 'LdapAnonimo', 'Critico', 'LDAP permite ler o diretório sem senha', 'Uma busca anônima devolveu objetos de %s: usuários, grupos e computadores podem ser listados por qualquer um da rede.' % base[:80],
                       'Desligue a leitura anônima (no AD: dsHeuristics e permissões de ANONYMOUS LOGON; no OpenLDAP: olcDisallows bind_anon).', 389)
    except (OSError, socket.timeout):
        pass
    finally:
        s.close()


# ---------------------------------------------------------------- SMB: sessão anônima e compartilhamentos sem senha
SHARES_COMUNS = ['Users', 'Public', 'Publico', 'Compartilhado', 'Compartilhamento', 'Arquivos', 'Dados', 'Share', 'Shared', 'Scan', 'Scanner', 'Digitalizacao', 'Backup', 'Backups',
                 'Transfer', 'Temp', 'Docs', 'Documentos', 'Fotos', 'Sistema', 'Financeiro', 'RH', 'TI', 'Install', 'Software', 'NETLOGON', 'SYSVOL', 'print$', 'homes', 'media',
                 'storage', 'data', 'files', 'anonymous', 'guest']


def _smb2(cmd, msg, sessao, arvore, corpo):
    cab = b'\xfeSMB' + struct.pack('<HHIHHIIQIIQ16s', 64, 0, 0, cmd, 1, 0, 0, msg, 0xFEFF, arvore, sessao, b'\x00' * 16)
    p = cab + corpo
    return struct.pack('>I', len(p)) + p


def _ler_smb(s):
    h = b''
    while len(h) < 4:
        x = s.recv(4 - len(h))
        if not x:
            return None
        h += x
    ln = struct.unpack('>I', h)[0] & 0xFFFFFF
    b = b''
    while len(b) < ln:
        x = s.recv(ln - len(b))
        if not x:
            return None
        b += x
    return b


def _ntlm_negociar():
    ntlm = b'NTLMSSP\x00' + struct.pack('<II', 1, 0xE2888297) + b'\x00' * 16 + bytes([10, 0, 0x63, 0x45, 0, 0, 0, 15])
    mech = _tlv(0x30, _tlv(0x06, bytes([0x2B, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10])))
    init = _tlv(0x30, _tlv(0xA0, mech) + _tlv(0xA2, _tlv(0x04, ntlm)))
    return _tlv(0x60, _tlv(0x06, bytes([0x2B, 6, 1, 5, 5, 2])) + _tlv(0xA0, init))


def _ntlm_anonimo():
    off = 72
    campos = struct.pack('<HHI', 1, 1, off) + struct.pack('<HHI', 0, 0, off + 1) * 5
    ntlm = b'NTLMSSP\x00' + struct.pack('<I', 3) + campos + struct.pack('<I', 0x00000A05 | 0x00080000) + bytes([10, 0, 0x63, 0x45, 0, 0, 0, 15]) + b'\x00'
    return _tlv(0xA1, _tlv(0x30, _tlv(0xA2, _tlv(0x04, ntlm))))


def _smb_anonimo(d, ip):
    try:
        s = socket.create_connection((ip, 445), 2)
    except (OSError, socket.timeout):
        return
    try:
        s.settimeout(4)
        dial = [0x0202, 0x0210, 0x0300, 0x0302]
        neg = struct.pack('<HHHHI16sQ', 36, len(dial), 1, 0, 0, uuid.uuid4().bytes, 0) + b''.join(struct.pack('<H', x) for x in dial)
        s.sendall(_smb2(0, 0, 0, 0, neg))
        r = _ler_smb(s)
        if not r or struct.unpack_from('<I', r, 8)[0] != 0:
            return

        def setup(tok):
            return struct.pack('<HBBIIHHQ', 25, 0, 1, 0, 0, 88, len(tok), 0) + tok
        s.sendall(_smb2(1, 1, 0, 0, setup(_ntlm_negociar())))
        r = _ler_smb(s)
        if not r or struct.unpack_from('<I', r, 8)[0] != 0xC0000016:
            return
        sessao = struct.unpack_from('<Q', r, 40)[0]
        _versao_ntlm(d, r)
        s.sendall(_smb2(1, 2, sessao, 0, setup(_ntlm_anonimo())))
        r = _ler_smb(s)
        if not r or struct.unpack_from('<I', r, 8)[0] != 0:
            return
        flags = struct.unpack_from('<H', r, 66)[0] if len(r) >= 68 else 0
        _servico(d, 445, 'aceita sessão anônima' + (' (como convidado)' if flags & 1 else ''))
        mid, abertos = 3, []
        for nome in SHARES_COMUNS:
            if REDE.cancelar:
                break
            cam = ('\\\\%s\\%s' % (ip, nome)).encode('utf-16-le')
            s.sendall(_smb2(3, mid, sessao, 0, struct.pack('<HHHH', 9, 0, 72, len(cam)) + cam))
            mid += 1
            r = _ler_smb(s)
            if not r or len(r) < 64:
                break
            if struct.unpack_from('<I', r, 8)[0] == 0:
                abertos.append(nome)
                tid = struct.unpack_from('<I', r, 36)[0]
                s.sendall(_smb2(4, mid, sessao, tid, struct.pack('<HH', 4, 0)))
                mid += 1
                _ler_smb(s)
        abertos = [x for x in abertos if x not in ('NETLOGON', 'SYSVOL')]
        if abertos:
            _achar(d, 'ShareAnonimo', 'Critico', 'Compartilhamento acessível sem senha: ' + ', '.join(abertos), 'Qualquer um da rede entra nessas pastas sem usuário nem senha (e ransomware também).',
                   "Tire o acesso de Everyone/Convidado/ANONYMOUS LOGON das pastas; no Samba, desligue 'guest ok' e 'map to guest'.", 445)
        elif flags & 1:
            _achar(d, 'SmbConvidado', 'Alerta', 'SMB aceita login de convidado', 'O servidor deixa entrar como convidado sem senha.', "Desative a conta convidado e 'map to guest' no Samba.", 445)
    except (OSError, socket.timeout, struct.error):
        pass
    finally:
        s.close()


# ---------------------------------------------------------------- SNMP: detalhes e comunidade 'private'
OIDS_SISTEMA = [bytes([0x2B, 6, 1, 2, 1, 1, i, 0]) for i in range(1, 7)]


def _pacote_snmp(comunidade, oids):
    vb = _tlv(0x30, b''.join(_tlv(0x30, _tlv(0x06, o) + b'\x05\x00') for o in oids))
    pdu = _tlv(0xA0, _tlv(0x02, os.urandom(4)) + _tlv(0x02, b'\x00') + _tlv(0x02, b'\x00') + vb)
    return _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, comunidade.encode()) + pdu)


def _valores_snmp(b):
    try:
        t = _ler_tlv(b, 0)
        o = t[1]
        for _ in range(2):
            o = _ler_tlv(b, o)[3]
        pdu = _ler_tlv(b, o)
        if pdu[0] != 0xA2:
            return None
        o = pdu[1]
        for _ in range(3):
            o = _ler_tlv(b, o)[3]
        lista = _ler_tlv(b, o)
        vals, o = [], lista[1]
        while o < lista[3]:
            vb = _ler_tlv(b, o)
            o = vb[3]
            oid = _ler_tlv(b, vb[1])
            v = _ler_tlv(b, oid[3])
            raw = b[v[1]:v[3]]
            if v[0] == 0x04:
                vals.append(_imprimivel(raw, 200))
            elif v[0] in (0x02, 0x43):
                vals.append(str(int.from_bytes(raw, 'big')))
            elif v[0] == 0x06:
                partes, x = ['1', '3'], 0
                for c in raw[1:]:
                    x = (x << 7) | (c & 0x7F)
                    if not c & 0x80:
                        partes.append(str(x))
                        x = 0
                vals.append('.'.join(partes))
            else:
                vals.append('')
        return vals
    except (TypeError, IndexError):
        return None


def _snmp_profundo(d, ip, publico):
    if publico:
        r = _udp(ip, 161, _pacote_snmp('public', OIDS_SISTEMA), 2)
        v = _valores_snmp(r) if r else None
        if v and len(v) >= 6:
            det = []
            if v[1]:
                det.append('OID ' + v[1])
            dias = int(v[2]) // 8640000 if v[2].isdigit() else -1
            if dias >= 0:
                det.append('%d dia(s) ligado' % dias)
            if v[3]:
                det.append('contato ' + v[3])
            if v[5]:
                det.append('local ' + v[5])
            if det:
                _servico(d, 161, ', '.join(det), 'SNMP')
            if dias > 365:
                _achar(d, 'SemReinicio', 'Alerta', 'Equipamento ligado há mais de um ano sem reiniciar', 'Indica que o firmware não é atualizado há muito tempo (%d dias).' % dias, 'Atualize o firmware do equipamento.', 161)
    r = _udp(ip, 161, _pacote_snmp('private', OIDS_SISTEMA[:1]), 2)
    if r and _valores_snmp(r) is not None:
        if 161 not in d['Portas']:
            d['Portas'].append(161)
        _servico(d, 161, "responde à comunidade 'private'", 'SNMP')
        _achar(d, 'SnmpPrivate', 'Critico', 'SNMP com a comunidade padrão "private"', "A comunidade 'private' normalmente permite ALTERAR a configuração do equipamento pela rede.", 'Troque as comunidades, use SNMPv3 com senha ou desligue o SNMP.', 161)


# ---------------------------------------------------------------- UPnP (SSDP), mDNS e DNS
def _ssdp(alvos):
    """M-SEARCH em multicast e direto para cada aparelho; devolve ip -> [servidor, location, igd]."""
    res = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.4)
    q = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
    try:
        try:
            s.sendto(q, ('239.255.255.250', 1900))
        except OSError:
            pass
        for ip in alvos:
            try:
                s.sendto(q, (ip, 1900))
            except OSError:
                pass
        fim = time.time() + 3.5
        while time.time() < fim:
            try:
                b, de = s.recvfrom(8192)
            except (OSError, socket.timeout):
                continue
            if de[0] not in alvos:
                continue
            t = b.decode('latin-1', 'replace')
            r = res.setdefault(de[0], ['', '', False])
            m = re.search(r'(?im)^SERVER:\s*(.+?)\s*$', t)
            if m:
                r[0] = m.group(1)
            m = re.search(r'(?im)^LOCATION:\s*(.+?)\s*$', t)
            if m and not r[1]:
                r[1] = m.group(1)
            if re.search(r'(?i)InternetGatewayDevice|WANIPConnection|WANPPPConnection', t):
                r[2] = True
    finally:
        s.close()
    return res


def _aplicar_ssdp(d, info):
    det = [info[0][:100]] if info[0] else []
    m = re.match(r'^http://([0-9.]+):(\d+)(/.*)$', info[1])
    if m and m.group(1) == d['IP']:
        h = _http_caminho(d['IP'], int(m.group(2)), False, m.group(3))
        if h:
            for campo in ('friendlyName', 'manufacturer', 'modelName', 'modelNumber', 'firmwareVersion', 'softwareVersion'):
                x = re.search('<%s>\\s*([^<]+?)\\s*</%s>' % (campo, campo), h['Corpo'])
                if x:
                    det.append('%s %s' % (campo, x.group(1)[:60]))
                    if campo == 'friendlyName' and not d['Nome']:
                        d['Nome'] = x.group(1)[:60]
                    if campo == 'modelName' and not d['Descricao']:
                        d['Descricao'] = x.group(1)[:60]
    if 1900 not in d['Portas']:
        d['Portas'].append(1900)
    _servico(d, 1900, ' · '.join(det), 'UPnP (SSDP)')
    if info[2]:
        _achar(d, 'UpnpIgd', 'Alerta', 'UPnP ligado no roteador', 'Qualquer programa ou vírus da rede pode abrir portas do roteador para a internet sem pedir senha.', 'Desligue o UPnP no roteador e abra só as portas necessárias manualmente.', 1900)


def _mdns(d, ip):
    q = bytes.fromhex('123400000001000000000000') + b'\x09_services\x07_dns-sd\x04_udp\x05local\x00' + b'\x00\x0c\x00\x01'
    r = _udp(ip, 5353, q, 1.5)
    if not r:
        return
    t = r.decode('latin-1', 'replace')
    tipos = []
    for m in re.finditer(r'_[a-z0-9-]{2,30}[\x00-\x1f]_(tcp|udp)', t):
        x = re.sub(r'[\x00-\x1f]', '.', m.group(0))
        if x not in tipos and x != '_services._udp':
            tipos.append(x)
    if tipos:
        if 5353 not in d['Portas']:
            d['Portas'].append(5353)
        _servico(d, 5353, 'anuncia ' + ', '.join(tipos)[:200], 'mDNS (Bonjour)')


def _dns_versao(d, ip):
    q = bytes.fromhex('abcd01000001000000000000') + b'\x07version\x04bind\x00' + b'\x00\x10\x00\x03'
    r = _udp(ip, 53, q, 1.5)
    if not r or len(r) < 12 or r[3] & 0x0F or r[7] == 0:
        return
    t = _imprimivel(r[30:], 120)
    m = re.search(r'(BIND\s*)?\d+\.\d+[\w.\-]*|dnsmasq-[\d.]+|Microsoft DNS [\d.]+|unbound [\d.]+|PowerDNS[\w .]*', t)
    if not m:
        return
    v = ('BIND ' + m.group(0)) if m.group(0).startswith('9.') else m.group(0)
    _servico(d, 53, 'versão do DNS: ' + v)
    _achar(d, 'DnsVersao', 'Info', 'Servidor DNS mostra a versão (%s)' % v[:40], 'Revela a versão exata do software para quem procura falhas.', 'Esconda a versão (version "none"; no BIND).', 53)


def _nome_windows(ma, mi, b):
    if ma == 5:
        return {0: 'Windows 2000', 1: 'Windows XP', 2: 'Windows XP x64 / Server 2003'}.get(mi, '')
    if ma == 6:
        return {0: 'Windows Vista / Server 2008', 1: 'Windows 7 / Server 2008 R2', 2: 'Windows 8 / Server 2012', 3: 'Windows 8.1 / Server 2012 R2'}.get(mi, '')
    if ma == 10:
        nomes = {14393: 'Windows Server 2016 (ou Windows 10 1607)', 17763: 'Windows Server 2019 (ou Windows 10 1809)', 20348: 'Windows Server 2022', 26100: 'Windows 11 24H2 / Server 2025'}
        if b in nomes:
            return nomes[b]
        if b >= 26200:
            return 'Windows 11 (25H2 ou mais novo)'
        if b >= 22000:
            return 'Windows 11 ' + {22000: '21H2', 22621: '22H2', 22631: '23H2'}.get(b, 'build %d' % b)
        if b >= 10240:
            return 'Windows 10' + {19045: ' 22H2', 19044: ' 21H2'}.get(b, '')
        return 'Windows 10 / Server'
    return ''


def _versao_ntlm(d, r):
    """O desafio NTLM (sem senha) traz a versão do Windows e o nome da máquina."""
    i = r.find(b'NTLMSSP\x00\x02\x00\x00\x00')
    if i < 0 or len(r) < i + 56:
        return
    n = r[i:]
    flags = struct.unpack_from('<I', n, 20)[0]
    try:
        ln, off = struct.unpack_from('<HxxI', n, 40)
        av, o = n[off:off + ln], 0
        while o + 4 <= len(av):
            tipo, tam = struct.unpack_from('<HH', av, o)
            if tipo == 0:
                break
            v = av[o + 4:o + 4 + tam].decode('utf-16-le', 'replace')
            if tipo == 1 and not d['Nome']:
                d['Nome'] = v
            if tipo == 2 and not d['Dominio']:
                d['Dominio'] = v
            o += 4 + tam
    except struct.error:
        pass
    if not flags & 0x02000000:
        return
    ma, mi, b = n[48], n[49], struct.unpack_from('<H', n, 50)[0]
    if not ma or _contem(' '.join(s.get('Detalhe') or '' for s in d['Servicos']), 'samba'):
        return
    d['WindowsVersao'] = '%d.%d.%d' % (ma, mi, b)
    nome = _nome_windows(ma, mi, b)
    if nome and b:
        d['SO'] = '%s (build %d)' % (nome, b)
        if ma < 6 or (ma == 6 and mi <= 3):
            _achar(d, 'WindowsSemSuporte', 'Critico', 'Windows sem suporte: ' + nome, 'Sistema sem atualizações de segurança da Microsoft.', 'Migre para uma versão com suporte ou isole a máquina.', 445)


def _versoes_windows(d):
    w = re.match(r'(\d+)\.(\d+)\.(\d+)$', d['WindowsVersao'] or '')
    if not w:
        return
    b = int(w.group(3))
    if _tem(d, 3389) and 0 < b <= 7601:
        _cve(d, 'Critico', 'Risco de BlueKeep (CVE-2019-0708)', 'Windows 7/2008 R2 ou anterior com Área de Trabalho Remota aberta: falha explorável sem senha se o patch de maio/2019 não estiver aplicado.', 'Aplique as atualizações, exija NLA e feche o RDP para quem não administra.', 3389)
    if d['Smb1'] and 0 < b <= 14393:
        _cve(d, 'Critico', 'Risco de EternalBlue (MS17-010)', 'SMBv1 ligado em Windows %s: se o patch MS17-010 não estiver instalado, a máquina é tomada sem senha (WannaCry).' % d['WindowsVersao'], 'Instale as atualizações de março/2017 e desligue o SMBv1.', 445)
    if b in (18362, 18363) and d['SmbDialeto'] == '3.1.1':
        _cve(d, 'Alerta', 'Risco de SMBGhost (CVE-2020-0796)', 'Windows 10 1903/1909 com SMB 3.1.1: confirme que a KB4551762 está instalada.', 'Atualize o Windows.', 445)


def _analisar_profundo(d, textos):
    if not ANALISE:
        return
    ip = d['IP']
    tls_portas = [p for p in PORTAS_TLS if _tem(d, p)]
    sondadas = 0
    for p in list(d['Portas']):
        if REDE.cancelar or sondadas >= 60:
            break
        if p in PORTAS_COM_TESTE or p in (1900, 5353, 161):
            continue
        ja = any(s['Porta'] == p and s.get('Detalhe') for s in d['Servicos'])
        if p == 1433:
            v = _versao_mssql(ip, p)
            if v:
                _servico(d, p, 'SQL Server ' + v)
                textos.append('SQL Server ' + v)
            continue
        if ja and p in PORTAS_WEB:
            continue
        sondadas += 1
        b, eh_tls = _sondar(ip, p)
        if eh_tls:
            if p not in tls_portas:
                tls_portas.append(p)
            continue
        if not b:
            if not ja and _tls_aceita(ip, p, 0x0303, CIFRAS_FORTES) and p not in tls_portas:
                tls_portas.append(p)
            continue
        mysql = _versao_mysql(b)
        resumo = 'MySQL ' + mysql if mysql else _resumo_banner(b)
        nome = None
        if b.startswith('SSH-'):
            nome = 'SSH'
        elif b.startswith('HTTP/'):
            nome = 'HTTP'
        elif mysql:
            nome = 'MySQL/MariaDB'
        elif b.startswith('220') and _contem(b, 'ftp'):
            nome = 'FTP'
        elif b.startswith('220') and _contem(b, 'smtp', 'esmtp', 'mail'):
            nome = 'SMTP'
        elif b.startswith('+OK'):
            nome = 'POP3'
        elif b.startswith('* OK'):
            nome = 'IMAP'
        elif b.startswith('RFB '):
            nome = 'VNC'
        if resumo and not ja:
            _servico(d, p, resumo, nome)
        textos.append(resumo)
        if b.startswith('HTTP/') and p not in PORTAS_WEB:
            _web_profundo(d, ip, p, False, textos)
        if b.startswith('SSH-') and p != 22:
            _analisar_ssh(d, ip, p)
    if _tem(d, 22) and not REDE.cancelar:
        _analisar_ssh(d, ip, 22)
    for p in tls_portas:
        if REDE.cancelar:
            break
        _analisar_tls(d, ip, p)
    for p in PORTAS_WEB:
        if _tem(d, p) and p not in (2375, 5985, 5986) and not REDE.cancelar:
            _web_profundo(d, ip, p, p in tls_portas, textos)
    if _tem(d, 389) and not REDE.cancelar:
        _ldap(d, ip)
    if _tem(d, 445) and not REDE.cancelar:
        _smb_anonimo(d, ip)
    if _tem(d, 53):
        _dns_versao(d, ip)
    _mdns(d, ip)
    _versoes(d)
    _versoes_windows(d)


def _analisar_dispositivo(d):
    ip = d['IP']
    textos = [d['Fabricante']]
    serv = d['Servicos']
    nb, grupo = _netbios(ip)
    if nb:
        d['NetBios'] = True
        if not d['Nome']:
            d['Nome'] = nb
        if grupo and not d['Dominio']:
            d['Dominio'] = grupo
    if _tem(d, 445):
        smb = _smb(ip)
        d['Smb1'] = smb['Smb1']
        d['SmbDialeto'] = smb['Dialeto']
        d['SmbAssinatura'] = smb['Assinatura']
        if smb['Respondeu']:
            serv.append({'Porta': 445, 'Nome': 'SMB', 'Detalhe': 'SMB %s, assinatura %s%s' % (smb['Dialeto'], smb['Assinatura'].lower(), ', SMBv1 ligado' if smb['Smb1'] else '')})
            if not d['SO']:
                d['SO'] = 'Windows (ou Samba)'
        if d['Smb1']:
            _achar(d, 'Smb1', 'Critico', 'SMBv1 ligado', 'O SMBv1 é o protocolo explorado pelo WannaCry e pelo NotPetya (EternalBlue).', 'Desligue o SMBv1 (no Windows: Disable-WindowsOptionalFeature SMB1Protocol; no Samba: server min protocol = SMB2).', 445)
        if smb['Respondeu'] and smb['Dialeto'] == '2.0.2':
            _achar(d, 'SmbAntigo', 'Alerta', 'SMB só até a versão 2.0.2', 'Sistema muito antigo: não suporta SMB 3 nem criptografia.', 'Atualize o sistema ou o equipamento.', 445)
        if smb['Respondeu'] and smb['Assinatura'] == 'Não exigida':
            _achar(d, 'SmbSemAssinatura', 'Alerta', 'Assinatura SMB não exigida', 'Permite ataques de retransmissão (NTLM relay) a partir de outra máquina da rede.', 'Exija a assinatura SMB por GPO (Microsoft network server: Digitally sign communications (always)). Comece pelos servidores.', 445)
    if _tem(d, 3389):
        d['Rdp'] = _rdp(ip)
        serv.append({'Porta': 3389, 'Nome': 'RDP', 'Detalhe': {'NLA': 'com NLA', 'TLS': 'sem NLA (TLS)', 'SemNLA': 'sem NLA', 'SemNegociacao': 'segurança antiga'}.get(d['Rdp'], '?')})
        if d['Rdp'] in ('SemNLA', 'SemNegociacao'):
            _achar(d, 'RdpSemNla', 'Critico', 'Área de Trabalho Remota sem NLA e sem criptografia forte', 'Qualquer um da rede chega à tela de login sem se autenticar antes (risco BlueKeep e força bruta).', "Ative 'Exigir Autenticação no Nível da Rede' (NLA) nas propriedades do sistema ou por GPO.", 3389)
        elif d['Rdp'] == 'TLS':
            _achar(d, 'RdpSemNla', 'Alerta', 'Área de Trabalho Remota sem NLA', 'A tela de login aparece antes da autenticação.', "Ative 'Exigir Autenticação no Nível da Rede' (NLA).", 3389)
    for p in (5900, 5901):
        if _tem(d, p):
            v = _vnc(ip, p)
            if v == 'SemSenha':
                _achar(d, 'VncSemSenha', 'Critico', 'VNC sem senha (porta %d)' % p, 'Qualquer pessoa da rede assume a tela deste dispositivo.', 'Defina senha forte no VNC ou desinstale; prefira acesso remoto com autenticação.', p)
    if _tem(d, 6379):
        r = (_tcp(ip, 6379, b'PING\r\n', 64, 3) or b'').decode('latin-1', 'replace')
        if r.startswith('+PONG'):
            _achar(d, 'BancoSemSenha', 'Critico', 'Redis sem senha', 'Qualquer um da rede lê e grava os dados (e pode chegar a executar comandos).', 'Configure requirepass, escute só em 127.0.0.1 ou restrinja no firewall.', 6379)
    if _tem(d, 11211):
        r = (_tcp(ip, 11211, b'stats\r\n', 64, 3) or b'').decode('latin-1', 'replace')
        if r.startswith('STAT'):
            _achar(d, 'BancoSemSenha', 'Alerta', 'Memcached aberto sem autenticação', 'Os dados em cache podem ser lidos por qualquer um da rede.', 'Escute só em 127.0.0.1 ou restrinja no firewall.', 11211)
    if _tem(d, 2375):
        h = _http(ip, 2375, False)
        if h and h['Status'] > 0:
            _achar(d, 'DockerAberto', 'Critico', 'API do Docker sem TLS', 'Quem acessa a porta 2375 controla os contêineres e, na prática, o servidor inteiro.', 'Desligue a API TCP ou exija TLS com certificado de cliente (porta 2376).', 2375)
    if _tem(d, 5555):
        _achar(d, 'AdbAberto', 'Critico', 'Depuração Android (ADB) aberta na rede', 'Permite instalar apps e executar comandos no aparelho (TV box, Android, quiosque).', 'Desligue a depuração pela rede nas opções de desenvolvedor.', 5555)
    if _tem(d, 21):
        b = _banner(ip, 21)
        textos.append(b)
        serv.append({'Porta': 21, 'Nome': 'FTP', 'Detalhe': b[:120]})
        a = _ftp(ip)
        if a == 'Anonimo':
            _achar(d, 'FtpAnonimo', 'Critico', 'FTP aceita login anônimo', 'Qualquer um da rede lista (e talvez grava) arquivos sem senha.', 'Desative o acesso anônimo.', 21)
        else:
            _achar(d, 'TextoClaro', 'Alerta', 'FTP sem criptografia', 'Usuário e senha trafegam em texto aberto na rede.', 'Troque por SFTP ou FTPS, ou desligue se não usa.', 21)
    if _tem(d, 23):
        b = _banner(ip, 23)
        textos.append(b)
        _achar(d, 'Telnet', 'Critico', 'Telnet ligado', 'Acesso remoto sem criptografia: a senha passa em texto aberto e é alvo de botnets (Mirai).', 'Desligue o Telnet e use SSH.', 23)
    if _tem(d, 22):
        b = _banner(ip, 22)
        textos.append(b)
        serv.append({'Porta': 22, 'Nome': 'SSH', 'Detalhe': b[:120]})
        m = re.search(r'OpenSSH_(\d+)\.(\d+)', b)
        if b.startswith('SSH-1.'):
            _achar(d, 'SshAntigo', 'Critico', 'SSH versão 1', 'Protocolo quebrado.', 'Atualize o equipamento e use só SSH-2.', 22)
        elif m and int(m.group(1)) < 7:
            _achar(d, 'SshAntigo', 'Alerta', 'OpenSSH muito antigo (%s.%s)' % (m.group(1), m.group(2)), 'Versões antigas têm falhas conhecidas.', 'Atualize o sistema.', 22)
        if not d['SO']:
            if 'Ubuntu' in b:
                d['SO'] = 'Linux (Ubuntu)'
            elif 'Debian' in b:
                d['SO'] = 'Linux (Debian)'
            elif 'OpenSSH' in b:
                d['SO'] = 'Linux / Unix'
    tem_https = any(_tem(d, p) for p in PORTAS_TLS if p in PORTAS_WEB)
    admin_http = False
    for p in PORTAS_WEB:
        if not _tem(d, p):
            continue
        tls = p in PORTAS_TLS
        h = _http(ip, p, tls)
        if h is None and not tls:
            h = _http(ip, p, True)
            tls = h is not None
        if not h:
            continue
        textos.append(' '.join([h['Servidor'], h['Titulo'], h['Corpo'][:3000]]))
        serv.append({'Porta': p, 'Nome': 'HTTPS' if tls else 'HTTP', 'Detalhe': ('%s %s' % (h['Titulo'], ('[' + h['Servidor'] + ']') if h['Servidor'] else '')).strip()[:150]})
        if p == 9200 and 'cluster_name' in h['Corpo']:
            _achar(d, 'BancoSemSenha', 'Critico', 'Elasticsearch sem senha', 'Os dados do índice podem ser lidos e apagados por qualquer um da rede.', 'Ative a segurança (xpack.security) e restrinja a porta.', 9200)
        if not tls and 'basic' in h['Autenticacao'].lower():
            _achar(d, 'HttpBasic', 'Alerta', 'Login HTTP Basic sem criptografia (porta %d)' % p, 'A senha vai em texto aberto a cada acesso.', 'Use HTTPS no painel do equipamento.', p)
        if not tls and (re.search(r'type=["\']?password', h['Corpo'], re.I) or 'basic' in h['Autenticacao'].lower()):
            admin_http = True
    if admin_http and not tem_https:
        _achar(d, 'PainelSemHttps', 'Alerta', 'Painel de administração sem HTTPS', 'A senha de administrador trafega em texto aberto na rede.', 'Ative o HTTPS no equipamento e desligue o acesso HTTP.', 80)
    _analisar_profundo(d, textos)
    for p in d['Portas']:
        info = PORTAS_CONHECIDAS.get(p)
        g = info[1] if info else 'OK'
        if g == 'OK' or any(a['Porta'] == p for a in d['Achados']):
            continue
        n = info[0]
        rec = 'Feche a porta se não usa, ou libere só para os IPs que precisam.'
        det = 'Serviço exposto para toda a rede interna.'
        cod = 'PortaRisco'
        if p in (1433, 3306, 5432, 1521, 27017, 9200, 6379):
            cod, det, rec = 'BancoExposto', 'Banco de dados acessível de qualquer máquina da rede.', 'Libere a porta só para os servidores de aplicação.'
        if p == 34567:
            det, rec = 'Porta de DVRs com falhas conhecidas de acesso sem senha.', 'Atualize o firmware, troque a senha e isole as câmeras numa rede separada.'
        if p == 37777:
            det, rec = 'Porta de gravadores Dahua/Intelbras, muito visada por ataques.', 'Atualize o firmware, troque a senha padrão e isole as câmeras numa rede separada.'
        if p == 1723:
            det, rec = 'VPN PPTP tem criptografia quebrada.', 'Troque por IPsec, WireGuard, OpenVPN ou SSL VPN.'
        if p == 8291:
            det, rec = 'Acesso de administração do MikroTik (Winbox), muito atacado.', 'Libere o Winbox só para a rede de gestão e mantenha o RouterOS atualizado.'
        if p in (502, 102, 47808):
            det, rec = 'Protocolo industrial/predial sem autenticação.', 'Isole em rede separada, sem acesso dos computadores comuns.'
        if p in (512, 513, 514):
            det, rec = 'Serviço remoto antigo sem criptografia.', 'Desligue e use SSH.'
        _achar(d, cod, g, '%s aberto (porta %d)' % (n, p), det, rec, p)
    sn = _snmp(ip)
    if sn:
        d['Snmp'] = '' if sn == 'respondeu' else sn
        textos.append(d['Snmp'])
        _achar(d, 'SnmpPublic', 'Alerta', 'SNMP com a comunidade padrão "public"', 'Qualquer um da rede lê a configuração do equipamento' + (' (%s)' % d['Snmp'] if d['Snmp'] else '') + '.', 'Troque a comunidade, use SNMPv3 ou desligue o SNMP.', 161)
    if ANALISE and not REDE.cancelar:
        _snmp_profundo(d, ip, bool(sn))
    d['Portas'].sort()
    d['Tipo'] = _classificar(d, ' '.join(textos))
    if not d['Descricao']:
        d['Descricao'] = d['Snmp'][:120]
    crit = len([a for a in d['Achados'] if a['Status'] == 'Critico'])
    alr = len([a for a in d['Achados'] if a['Status'] == 'Alerta'])
    d['Pontuacao'] = 100 - min(50, crit * 10) - min(40, alr * 2)
    d['Pior'] = 'Critico' if crit else ('Alerta' if alr else 'OK')


def _rotulo(d):
    return '%s (%s)' % (d['IP'], d['Nome']) if d['Nome'] else d['IP']


def _consolidar(res):
    por, ordem = {}, []
    crit = alr = 0
    for d in res['Dispositivos']:
        for a in d['Achados']:
            tit = re.sub(r' \(porta [^)]*\)', '', a['Titulo'])
            chave = '%s|%s|%s' % (a['Codigo'], a['Status'], tit)
            if chave not in por:
                por[chave] = {'Codigo': a['Codigo'], 'Status': a['Status'], 'Titulo': tit, 'Detalhe': a['Detalhe'], 'Recomendacao': a['Recomendacao'], 'Hosts': []}
                ordem.append(chave)
            r = _rotulo(d)
            if r not in por[chave]['Hosts']:
                por[chave]['Hosts'].append(r)
            if a['Status'] == 'Critico':
                crit += 1
            elif a['Status'] == 'Alerta':
                alr += 1
    res['Achados'] = [por[k] for k in ordem]
    iot, pcs, relay, rdp, sem = [], [], [], [], []
    for d in res['Dispositivos']:
        if d['Tipo'] in ('Computador Windows', 'Servidor Windows', 'Controlador de domínio', 'Esta máquina'):
            pcs.append(_rotulo(d))
        if d['Tipo'] in ('Câmera / DVR', 'Impressora', 'Telefonia (VoIP)', 'Android / TV box'):
            iot.append(_rotulo(d))
        if d['NetBios'] and d['SmbAssinatura'] == 'Não exigida':
            relay.append(_rotulo(d))
        if 3389 in d['Portas'] and not d['EstaMaquina']:
            rdp.append(_rotulo(d))
        if d['Tipo'] == 'Não identificado':
            sem.append(_rotulo(d))
    if iot and pcs:
        res['Achados'].append({'Codigo': 'RedePlana', 'Status': 'Alerta', 'Titulo': 'Câmeras, impressoras e outros aparelhos na mesma rede dos computadores',
                               'Detalhe': '%d aparelho(s) de IoT dividem a rede com %d computador(es). Esses aparelhos raramente recebem atualização e viram porta de entrada.' % (len(iot), len(pcs)),
                               'Recomendacao': 'Separe em VLAN/rede própria (câmeras, impressoras, convidados) e libere só o necessário entre elas.', 'Hosts': iot})
        alr += 1
    if len(relay) >= 2:
        res['Achados'].append({'Codigo': 'RiscoRelay', 'Status': 'Alerta', 'Titulo': 'Rede vulnerável a captura e retransmissão de senhas (NetBIOS/LLMNR + SMB sem assinatura)',
                               'Detalhe': 'Máquinas respondem por NetBIOS e não exigem assinatura SMB: um invasor na rede consegue capturar hashes de senha e reutilizá-los (ataques tipo Responder/NTLM relay).',
                               'Recomendacao': 'Desligue NetBIOS e LLMNR por GPO e exija assinatura SMB.', 'Hosts': relay})
        alr += 1
    if rdp:
        res['Achados'].append({'Codigo': 'RdpNaRede', 'Status': 'Info', 'Titulo': 'Área de Trabalho Remota aberta em %d dispositivo(s)' % len(rdp),
                               'Detalhe': 'RDP é o caminho preferido de ransomware para se espalhar pela rede.', 'Recomendacao': 'Libere o RDP só para quem administra (firewall/GPO) e nunca direto para a internet.', 'Hosts': rdp})
    if sem:
        res['Achados'].append({'Codigo': 'NaoIdentificado', 'Status': 'Info', 'Titulo': '%d dispositivo(s) não identificado(s)' % len(sem),
                               'Detalhe': 'Confira se são conhecidos. Aparelhos desconhecidos na rede podem ser de terceiros.',
                               'Recomendacao': 'Identifique cada um e mantenha um inventário. Considere controle de acesso à rede (802.1X) ou separar a rede de visitantes.', 'Hosts': sem})
    peso = {'Critico': 0, 'Alerta': 1, 'Info': 2}
    res['Achados'].sort(key=lambda a: (peso.get(a['Status'], 3), -len(a['Hosts'])))
    res['Resumo'] = {'Critico': 0, 'Alerta': 0, 'Info': 0, 'OK': 0}
    for a in res['Achados']:
        res['Resumo'][a['Status'] if a['Status'] in res['Resumo'] else 'OK'] += 1
    res['Pontuacao'] = 100 - min(50, crit * 10) - min(40, alr * 2)


def analisar_rede(faixas, cliente=''):
    from concurrent.futures import ThreadPoolExecutor
    t0 = time.time()
    res = {'Cliente': cliente, 'Versao': AGENTE, 'Inicio': iso(), 'Fim': '', 'Segundos': 0, 'Cancelada': False, 'Maquina': socket.gethostname(),
           'Faixas': [], 'FaixasDescricao': [], 'EnderecosVerificados': 0, 'RedesLocais': redes_locais(), 'Dispositivos': [], 'Achados': [], 'Avisos': [],
           'Resumo': {'Critico': 0, 'Alerta': 0, 'Info': 0, 'OK': 0}, 'Pontuacao': 100}
    enderecos = []
    for f in faixas:
        n = rede_valida(f)
        if not n or n.version != 4:
            res['Avisos'].append('Faixa ignorada (inválida): %s' % f)
            continue
        if not n.is_private:
            res['Avisos'].append('Faixa ignorada (só redes privadas): %s' % f)
            continue
        hosts = list(n.hosts()) if n.num_addresses > 2 else list(n)
        if len(enderecos) + len(hosts) > 4096:
            res['Avisos'].append('Limite de 4096 endereços: parte de %s ficou de fora.' % f)
            hosts = hosts[:max(0, 4096 - len(enderecos))]
        res['Faixas'].append(str(n))
        desc = ''
        for rl in res['RedesLocais']:
            try:
                if ipaddress.ip_address(rl['IP']) in n:
                    vpn = bool(re.search(r'tun|tap|wg|ppp|vpn|tailscale|zt', rl['Interface'], re.I))
                    desc = (' · VPN (%s)' if vpn else ' · rede local (%s)') % rl['Interface']
                    break
            except ValueError:
                pass
        res.setdefault('FaixasDescricao', []).append(str(n) + desc)
        enderecos.extend(str(h) for h in hosts)
    res['EnderecosVerificados'] = len(enderecos)
    locais = ips_locais()
    gws = set(r['Gateway'] for r in res['RedesLocais'] if r['Gateway'])
    vivos = {}
    pinga = existe('ping')
    REDE.etapa = 'Procurando dispositivos (%d endereços)' % len(enderecos)

    def descobrir(ip):
        if REDE.cancelar:
            return None
        ok_ping = False
        if pinga:
            ok_ping = cmd(['ping', '-c', '1', '-W', '1', ip], 4)[0] == 0
        porta_ok = False
        abertas = []
        for p in PORTAS_DESCOBERTA:
            r = _conectar(ip, p, 0.6)
            if r:
                porta_ok = True
                if r == 'aberta':
                    abertas.append(p)
                if not ok_ping and r == 'recusada':
                    break
        return (ip, ok_ping, porta_ok, abertas)
    feitos = 0
    with ThreadPoolExecutor(128) as ex:
        for r in ex.map(descobrir, enderecos):
            feitos += 1
            REDE.progresso = int(40 * feitos / max(1, len(enderecos)))
            if r and (r[1] or r[2]):
                vivos[r[0]] = r
    arp = {}
    for linha in ler_arquivo('/proc/net/arp').splitlines()[1:]:
        c = linha.split()
        if len(c) >= 4 and c[2] == '0x2' and c[3] != '00:00:00:00:00:00':
            arp[c[0]] = c[3].upper()
    for ip in arp:
        if ip in enderecos and ip not in vivos:
            vivos[ip] = (ip, False, False, [])
    res['PorPing'] = sum(1 for v in vivos.values() if v[1])
    res['PorPortas'] = sum(1 for v in vivos.values() if not v[1] and v[2])
    res['PorArp'] = sum(1 for v in vivos.values() if not v[1] and not v[2])
    for ip in locais:
        if ip in enderecos and ip not in vivos:
            vivos[ip] = (ip, True, True, [])
    outros = [ip for ip in vivos if ip not in locais and ip not in gws]
    res['Responderam'] = len([ip for ip in vivos if ip not in locais])
    if not outros:
        res['Avisos'].append('Nenhum outro dispositivo%s respondeu em %d endereço(s) (%s), nem ao ping, nem às portas TCP, nem ao ARP. '
                             'Isso acontece quando esta máquina está sozinha na rede, em nuvem (a rede virtual não deixa ver os vizinhos) '
                             'ou quando o firewall da rede isola as máquinas. Rode o agente numa máquina da rede interna do cliente ou informe a faixa certa.'
                             % (' além do gateway' if any(ip in gws for ip in vivos) else '', len(enderecos), ', '.join(res['Faixas'])))
    if REDE.cancelar:
        res['Cancelada'] = True
    lista_portas = portas_profundas() if ANALISE else sorted(set(list(PORTAS_CONHECIDAS.keys()) + [62078]))
    dispositivos = []
    for ip in sorted(vivos, key=lambda x: ipaddress.ip_address(x)):
        _, ok_ping, _, ab = vivos[ip]
        mac = arp.get(ip, '')
        if ip in locais:
            for r in res['RedesLocais']:
                if r['IP'] == ip:
                    mac = r['MAC']
        dispositivos.append({'IP': ip, 'Nome': '', 'Dominio': '', 'MAC': mac, 'Fabricante': _fabricante(mac), 'Tipo': '', 'SO': '', 'Descricao': '',
                             'RespondePing': ok_ping, 'EstaMaquina': ip in locais, 'Gateway': ip in gws, 'Portas': list(ab), 'Servicos': [], 'Achados': [],
                             'Pontuacao': 100, 'Pior': 'OK', 'Smb1': False, 'SmbDialeto': '', 'SmbAssinatura': '', 'WindowsVersao': '', 'Rdp': '', 'Snmp': '',
                             'NetBios': False, 'ControladorDominio': False})
    REDE.etapa = 'Verificando portas de %d dispositivo(s)' % len(dispositivos)

    trava = threading.Lock()

    def porta_de(par):
        d, p = par
        if REDE.cancelar or p in d['Portas']:
            return
        if _conectar(d['IP'], p, 0.8) == 'aberta':
            with trava:
                if p not in d['Portas']:
                    d['Portas'].append(p)
    pares = [(d, p) for d in dispositivos for p in lista_portas]
    feitos = 0
    # cada (aparelho, porta) em paralelo: ~1.400 portas por aparelho no modo análise
    with ThreadPoolExecutor(400 if ANALISE else 64) as ex:
        for _ in ex.map(porta_de, pares, chunksize=64):
            feitos += 1
            if feitos % 200 == 0:
                REDE.progresso = 40 + int(30 * feitos / max(1, len(pares)))
    for d in dispositivos:
        d['Portas'].sort()
        try:
            d['Nome'] = socket.gethostbyaddr(d['IP'])[0]
        except (OSError, socket.herror):
            pass
    upnp = {}
    if ANALISE and dispositivos and not REDE.cancelar:
        REDE.etapa = 'Procurando UPnP (SSDP)'
        upnp = _ssdp([d['IP'] for d in dispositivos if not d['EstaMaquina']])
    REDE.etapa = 'Testando serviços'
    feitos = 0

    def testar(d):
        if REDE.cancelar:
            return
        try:
            if d['IP'] in upnp:
                _aplicar_ssdp(d, upnp[d['IP']])
            _analisar_dispositivo(d)
        except Exception as ex:
            res['Avisos'].append('%s: %s' % (d['IP'], ex))
    with ThreadPoolExecutor(12) as ex:
        for _ in ex.map(testar, dispositivos):
            feitos += 1
            REDE.progresso = 70 + int(27 * feitos / max(1, len(dispositivos)))
    res['Dispositivos'] = dispositivos
    REDE.etapa = 'Consolidando'
    _consolidar(res)
    res['Cancelada'] = REDE.cancelar
    res['Fim'] = iso()
    res['Segundos'] = round(time.time() - t0, 1)
    REDE.progresso = 100
    REDE.etapa = 'Cancelada' if REDE.cancelar else 'Concluída'
    return res


def iniciar_rede(faixas=None):
    if REDE.rodando:
        return False, 'Já tem uma análise em andamento.'
    faixas = [f for f in (faixas or []) if f] or faixas_sugeridas()
    if not faixas:
        return False, 'Informe pelo menos uma faixa de rede, por exemplo 192.168.0.0/24.'
    REDE.rodando, REDE.cancelar, REDE.erro, REDE.inicio, REDE.fim, REDE.progresso = True, False, '', iso(), '', 0

    def rodar():
        try:
            r = analisar_rede(faixas, carregar_config().get('Cliente', ''))
            if not r['Cancelada'] or not os.path.exists(ARQ_REDE):
                gravar_json(ARQ_REDE, r)
            EVENTOS.novo('Info', 'Análise da rede', 'Análise da rede concluída: %d dispositivo(s), %d crítico(s), %d alerta(s), pontuação %d' % (
                len(r['Dispositivos']), r['Resumo']['Critico'], r['Resumo']['Alerta'], r['Pontuacao']))
        except Exception as ex:
            REDE.erro = str(ex)
            log('[Erro] Análise da rede: %s' % traceback.format_exc())
        finally:
            REDE.fim = iso()
            REDE.rodando = False
    threading.Thread(target=rodar, daemon=True).start()
    return True, 'Iniciada: ' + ', '.join(faixas)


# ---------------------------------------------------------------------------
# Envio para o Mais Detect Central
# ---------------------------------------------------------------------------

def montar_envio():
    estado = ler_json(ARQ_ESTADO)
    if not estado:
        return None
    cfg = carregar_config()
    st = status_protecao(cfg)
    bloqs = []
    for a in acoes_ativas('BloqueioIP'):
        bloqs.append({'Id': a['Id'], 'Ip': a['Alvo'], 'Motivo': a['Motivo'], 'CriadoEm': a['CriadoEm'], 'ExpiraEm': a.get('ExpiraEm', ''),
                      'Automatico': a['Motivo'].startswith('[auto]')})
    alertas = []
    limite = datetime.now(timezone.utc) - timedelta(hours=24)
    for linha in ler_arquivo(ARQ_ALERTAS_PROT).splitlines()[-300:]:
        try:
            a = json.loads(linha)
            q = datetime.strptime(a['Quando'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        except (ValueError, KeyError):
            continue
        if q >= limite and a.get('Gravidade') in ('Critico', 'Alerta'):
            alertas.append(a)
    if ANALISE:
        estado['Modo'] = 'Analise'
        estado['Plataforma'] = 'Linux'
        estado['Rede'] = ler_json(ARQ_REDE)
        alertas = []
    else:
        estado['Protecao'] = {'Instalada': st['Instalada'], 'Bloqueios': bloqs, 'Sentinela': st['Sentinela'], 'Alertas': alertas[-20:]}
    estado['Enviador'] = ('analise-' if ANALISE else '') + AGENTE
    estado['Maquina'] = socket.gethostname()
    return estado, (alertas[-1]['Id'] if alertas else '')


def enviar_central(forcar=False):
    cfg = carregar_config()
    url = (cfg['Central'].get('Url') or '').rstrip('/')
    token = cfg['Central'].get('Token') or ''
    if not url or not token:
        return False, 'Envio para o Central não configurado.'
    m = montar_envio()
    if not m:
        return False, 'Ainda não há verificação para enviar.'
    estado, ult_alerta = m
    if cfg['Central'].get('Pin') and url.startswith('https://'):
        return enviar_com_pin(url, token, cfg['Central']['Pin'], estado)
    ult = ler_json(ARQ_ENVIO, {}) or {}
    if not forcar and ult.get('DataColeta') == estado.get('DataColeta') and ult.get('UltimoAlerta', '') == ult_alerta:
        d = ler_data(ult.get('EnviadoEm'))
        if d and agora() - d < timedelta(minutes=30):
            return True, 'Nada novo.'
    corpo = json.dumps(estado, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(url + '/api/coleta', corpo, {'Content-Type': 'application/json; charset=utf-8', 'Authorization': 'Bearer ' + token,
                                                              'User-Agent': 'MaisDetect-Linux/' + VERSAO})
    erro = ''
    for t in range(3):
        try:
            r = urllib.request.urlopen(req, timeout=60)
            r.read()
            gravar_json(ARQ_ENVIO, {'DataColeta': estado.get('DataColeta'), 'EnviadoEm': iso(), 'UltimoAlerta': ult_alerta, 'Erro': ''})
            log('Enviado para o Central (%d KB): HTTP %d' % (len(corpo) // 1024, r.status))
            return True, 'Enviado (HTTP %d).' % r.status
        except urllib.error.HTTPError as ex:
            erro = 'HTTP %d: %s' % (ex.code, ex.read()[:200].decode('utf-8', 'replace'))
            if ex.code in (400, 401, 403):
                break
        except Exception as ex:
            erro = str(ex)
        time.sleep(5 * (t + 1))
    ult['Erro'] = erro
    ult['ErroEm'] = iso()
    gravar_json(ARQ_ENVIO, ult)
    log('[Erro] Envio para o Central: ' + erro)
    return False, erro


def enviar_com_pin(url, token, pin, estado):
    """POST HTTPS para a Central com certificado próprio: confere a impressão digital (SHA-256) em vez da cadeia."""
    import http.client
    u = urllib.parse.urlparse(url)
    corpo = json.dumps(estado, ensure_ascii=False).encode('utf-8')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    erro = ''
    for t in range(3):
        try:
            c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=60, context=ctx)
            c.connect()
            der = c.sock.getpeercert(True)
            if hashlib.sha256(der).hexdigest().upper() != pin.replace(':', '').upper():
                c.close()
                return False, 'O certificado do servidor não é o da sua Central (impressão digital diferente). Nada foi enviado.'
            c.request('POST', (u.path.rstrip('/') or '') + '/api/coleta', corpo, {'Content-Type': 'application/json; charset=utf-8',
                      'Authorization': 'Bearer ' + token, 'User-Agent': 'MaisDetect-Linux/' + VERSAO})
            r = c.getresponse()
            txt = r.read(500).decode('utf-8', 'replace')
            c.close()
            if r.status == 200:
                log('Enviado para o Central (%d KB): HTTP 200' % (len(corpo) // 1024))
                return True, 'Enviado (HTTP 200, %d KB).' % (len(corpo) // 1024)
            erro = 'HTTP %d: %s' % (r.status, txt[:200])
            if r.status in (400, 401, 403):
                break
        except Exception as ex:
            erro = str(ex)
        time.sleep(5 * (t + 1))
    log('[Erro] Envio para o Central: ' + erro)
    return False, erro


# ---------------------------------------------------------------------------
# Motor (laço de verificações) e painel web
# ---------------------------------------------------------------------------

MOTOR = {'Etapa': 'Iniciando', 'Rodando': False, 'Pedido': '', 'ProximaRapida': '', 'ProximaCompleta': '', 'Erro': '', 'Inicio': iso()}


def laco_motor():
    ult_rap = 0
    ult_comp = 0
    ult_lista = 0
    ult_envio = 0
    while True:
        try:
            cfg = carregar_config()
            t = time.time()
            pedido = MOTOR.get('Pedido')
            completo = pedido == 'completo' or t - ult_comp >= int(cfg.get('IntervaloCompleto') or 15) * 60
            rapida = pedido == 'rapida' or t - ult_rap >= int(cfg.get('Intervalo') or 5) * 60
            if completo or rapida:
                MOTOR['Pedido'] = ''
                MOTOR['Rodando'] = True
                ini = time.time()
                verificar(completo)
                MOTOR['Rodando'] = False
                MOTOR['UltimaDuracao'] = round(time.time() - ini, 1)
                ult_rap = time.time()
                if completo:
                    ult_comp = time.time()
                MOTOR['ProximaRapida'] = iso(datetime.fromtimestamp(ult_rap + int(cfg.get('Intervalo') or 5) * 60))
                MOTOR['ProximaCompleta'] = iso(datetime.fromtimestamp(ult_comp + int(cfg.get('IntervaloCompleto') or 15) * 60))
            if expirar_bloqueios():
                FIREWALL.aplicar(cfg, True)
            if cfg.get('ProtecaoAutomatica') and t - ult_lista >= 3600:
                ult_lista = t
                if atualizar_listas(cfg):
                    FIREWALL.aplicar(cfg, True)
            if cfg['Central'].get('Url') and t - ult_envio >= 300:
                ult_envio = t
                threading.Thread(target=enviar_central, daemon=True).start()
            MOTOR['Erro'] = ''
        except Exception as ex:
            MOTOR['Rodando'] = False
            MOTOR['Erro'] = str(ex)
            log('[Erro] Motor: %s' % traceback.format_exc())
        for _ in range(10):
            if MOTOR.get('Pedido'):
                break
            time.sleep(1)


class ServidorThreads(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Painel(BaseHTTPRequestHandler):
    server_version = 'MaisDetect/' + VERSAO

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        h = (self.headers.get('Host') or '').split(':')[0].strip('[]').lower()
        return h in ('localhost', '127.0.0.1', '::1')

    def _responder(self, cod, tipo, corpo):
        if isinstance(corpo, str):
            corpo = corpo.encode('utf-8')
        self.send_response(cod)
        self.send_header('Content-Type', tipo)
        self.send_header('Content-Length', str(len(corpo)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(corpo)

    def _json(self, obj, cod=200):
        self._responder(cod, 'application/json; charset=utf-8', json.dumps(obj, ensure_ascii=False))

    def _corpo(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 2 * 1024 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode('utf-8') or '{}')
        except ValueError:
            return {}

    def do_GET(self):
        if not self._host_ok():
            return self._responder(403, 'text/plain', 'Acesso recusado.')
        u = urllib.parse.urlparse(self.path)
        try:
            if u.path in ('/', '/index.html'):
                return self._responder(200, 'text/html; charset=utf-8', PAINEL_HTML.replace('__LOGO__', LOGO))
            if u.path == '/api/estado':
                cfg = carregar_config()
                return self._json({'Relatorio': ler_json(ARQ_ESTADO, {}), 'Motor': MOTOR, 'Historico': (ler_json(ARQ_HIST, []) or [])[-400:],
                                   'Eventos': (ler_json(ARQ_EVENTOS, []) or [])[-100:], 'Versao': VERSAO, 'Cliente': cfg['Cliente'],
                                   'Central': {'Url': cfg['Central'].get('Url', ''), 'Envio': ler_json(ARQ_ENVIO, {})}})
            if u.path == '/api/protecao':
                cfg = carregar_config()
                st = status_protecao(cfg)
                st['Config'] = cfg['Protecao']
                st['ProtecaoAutomatica'] = cfg.get('ProtecaoAutomatica')
                st['Acoes'] = sorted(journal(), key=lambda a: a.get('CriadoEm', ''), reverse=True)[:300]
                st['Falhas'] = SENTINELA.resumo_falhas()
                st['TopIps'] = SENTINELA.top_ips(15)
                al = []
                for linha in ler_arquivo(ARQ_ALERTAS_PROT).splitlines()[-100:]:
                    try:
                        al.append(json.loads(linha))
                    except ValueError:
                        pass
                st['Alertas'] = list(reversed(al))
                return self._json(st)
            if u.path == '/api/correcoes':
                return self._json({'Reforcos': status_reforcos()})
            if u.path == '/api/portas':
                return self._json({'Portas': portas_abertas()})
            if u.path == '/api/ips-conectados':
                return self._json({'Ips': ips_conectados()})
            if u.path == '/api/alertas':
                a = carregar_alertas()
                for g, k in CAMPOS_SECRETOS:
                    a[g][k] = '********' if a[g].get(k) else ''
                return self._json(a)
        except Exception as ex:
            log('[Erro] Painel GET %s: %s' % (u.path, traceback.format_exc()))
            return self._json({'Ok': False, 'Mensagem': str(ex)}, 500)
        self._json({'Ok': False, 'Mensagem': 'Não encontrado.'}, 404)

    def do_POST(self):
        if not self._host_ok() or self.headers.get('X-MaisDetect') != '1':
            return self._responder(403, 'text/plain', 'Acesso recusado.')
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        b = self._corpo()
        try:
            if u.path == '/api/verificar':
                MOTOR['Pedido'] = 'completo' if q.get('completo') else 'rapida'
                return self._json({'Ok': True})
            if u.path == '/api/corrigir':
                res = []
                for ident in b.get('Reforcos') or []:
                    ok, msg = aplicar_reforco(str(ident))
                    res.append({'Reforco': ident, 'Ok': ok, 'Mensagem': msg})
                MOTOR['Pedido'] = 'rapida'
                return self._json({'Resultados': res})
            if u.path == '/api/desfazer':
                ok, msg = desfazer(str(b.get('Id')))
                MOTOR['Pedido'] = 'rapida'
                return self._json({'Ok': ok, 'Mensagem': msg})
            if u.path == '/api/fecharportas':
                res = []
                for p in b.get('Portas') or []:
                    ok, msg = fechar_porta(p.get('Porta'), p.get('Protocolo', 'tcp'))
                    res.append({'Porta': p.get('Porta'), 'Ok': ok, 'Mensagem': msg})
                MOTOR['Pedido'] = 'rapida'
                return self._json({'Resultados': res})
            if u.path == '/api/bloquear':
                a, msg = bloquear_ip(str(b.get('Ip', '')), 'Manual: ' + str(b.get('Motivo') or 'pelo painel')[:100], float(b.get('Horas') or 0), False)
                return self._json({'Ok': a is not None, 'Mensagem': msg})
            if u.path == '/api/protecao/ligar':
                cfg = carregar_config()
                cfg['ProtecaoAutomatica'] = bool(b.get('Ativo'))
                salvar_config(cfg)
                if cfg['ProtecaoAutomatica']:
                    atualizar_listas(cfg)
                    ok = FIREWALL.aplicar(cfg, True)
                else:
                    FIREWALL.remover()
                    ok = True
                EVENTOS.novo('Info', 'Proteção', 'Proteção ' + ('ligada' if cfg['ProtecaoAutomatica'] else 'desligada') + ' pelo painel')
                return self._json({'Ok': ok, 'Mensagem': FIREWALL.erro or 'OK'})
            if u.path == '/api/protecao/config':
                cfg = carregar_config()
                novo = b.get('Protecao') or {}
                redes = []
                for r in novo.get('RedesLiberadas') or []:
                    n = rede_valida(r)
                    if n:
                        redes.append(str(n))
                novo['RedesLiberadas'] = colapsar(redes) if redes else []
                url = (novo.get('Listas') or {}).get('UrlPropria', '')
                if url and not re.match(r'^https://', url):
                    return self._json({'Ok': False, 'Mensagem': 'A URL da lista precisa começar com https://'})
                mesclar(cfg['Protecao'], novo)
                salvar_config(cfg)
                if cfg.get('ProtecaoAutomatica'):
                    atualizar_listas(cfg)
                    FIREWALL.aplicar(cfg, True)
                return self._json({'Ok': True, 'Mensagem': 'Configuração salva.', 'Config': cfg['Protecao']})
            if u.path == '/api/protecao/listas':
                cfg = carregar_config()
                atualizar_listas(cfg, True)
                FIREWALL.aplicar(cfg, True)
                return self._json({'Ok': True})
            if u.path == '/api/alertas':
                atual = carregar_alertas()
                novo = b or {}
                for g, k in CAMPOS_SECRETOS:
                    if (novo.get(g) or {}).get(k) == '********':
                        novo[g][k] = atual[g][k]
                mesclar(atual, novo)
                salvar_alertas(atual)
                return self._json({'Ok': True})
            if u.path == '/api/alertas/teste':
                r = enviar_alerta('Teste', 'Teste de alerta do painel.', 'teste', True)
                return self._json({'Resultados': r or [{'Canal': '-', 'Ok': False, 'Mensagem': 'Nenhum canal ativo.'}]})
            if u.path == '/api/central/enviar':
                ok, msg = enviar_central(True)
                return self._json({'Ok': ok, 'Mensagem': msg})
        except Exception as ex:
            log('[Erro] Painel POST %s: %s' % (u.path, traceback.format_exc()))
            return self._json({'Ok': False, 'Mensagem': str(ex)}, 500)
        self._json({'Ok': False, 'Mensagem': 'Não encontrado.'}, 404)


def servico():
    if not eh_root():
        print('O serviço precisa rodar como root.')
        sys.exit(1)
    for d in (DIR_VAR,):
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700)
    cfg = carregar_config()
    log('Mais Detect %s iniciando para o cliente %s' % (VERSAO, cfg['Cliente']))
    EVENTOS.novo('Info', 'Agente', 'Mais Detect %s iniciado' % VERSAO)
    if cfg.get('ProtecaoAutomatica'):
        FIREWALL.aplicar(cfg, True)
    for alvo in (laco_motor, SENTINELA.ler_logs, SENTINELA.vigiar_mineracao, SENTINELA.vigiar_ransomware, SENTINELA.escrever_pulso):
        threading.Thread(target=alvo, daemon=True).start()
    threading.Thread(target=SENTINELA.carregar_historico, daemon=True).start()
    srv = None
    for tent in range(30):
        try:
            srv = ServidorThreads(('127.0.0.1', int(cfg.get('Porta') or 8787)), Painel)
            break
        except OSError as ex:
            log('[Aviso] Porta do painel ocupada (%s), tentando de novo' % ex)
            time.sleep(10)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    if srv:
        log('Painel em http://localhost:%d' % srv.server_address[1])
        srv.serve_forever()
    else:
        while True:
            time.sleep(3600)


# ---------------------------------------------------------------------------
# Cliente de análise (terminal): só lê a máquina e a rede, mostra, envia e sai
# ---------------------------------------------------------------------------

class Cores(object):
    def __init__(self):
        self.on = sys.stdout.isatty() and os.environ.get('NO_COLOR') is None

    def __call__(self, cod, txt):
        return '\033[%sm%s\033[0m' % (cod, txt) if self.on else txt


def _quebrar(txt, recuo, largura=100):
    import textwrap
    return textwrap.fill(txt or '', width=largura, initial_indent=recuo, subsequent_indent=recuo)


def relatorio_terminal(r, rede):
    cor = Cores()
    rot = {'Critico': cor('1;31', 'CRÍTICO'), 'Alerta': cor('1;33', 'ALERTA '), 'Info': cor('36', 'INFO   '), 'Erro': cor('35', 'ERRO   ')}
    linha = '=' * 78
    print()
    print(cor('1', linha))
    print(cor('1', ' Mais Detect - análise de %s / %s' % (r.get('Cliente') or '-', r['Maquina'])))
    print(cor('1', linha))
    s = r['Resumo']
    print(' Máquina: pontuação %s   (%d crítico(s), %d alerta(s), %d ok)' % (cor('1', str(r['Pontuacao'])), s['Critico'], s['Alerta'], s['OK']))
    peso = {'Critico': 0, 'Alerta': 1, 'Erro': 2, 'Info': 3}
    for a in sorted([x for x in r['Achados'] if x['Status'] in ('Critico', 'Alerta', 'Erro')], key=lambda x: peso[x['Status']]):
        print(' %s %s: %s' % (rot[a['Status']], a['Categoria'], a['Item']))
        if a.get('Detalhe'):
            print(_quebrar(a['Detalhe'], '          '))
        if a.get('Recomendacao'):
            print(_quebrar('Recomendação: ' + a['Recomendacao'], '          '))
    if rede:
        rs = rede['Resumo']
        print()
        print(cor('1', '-' * 78))
        print(' Rede (%s): pontuação %s   %d dispositivo(s), %d crítico(s), %d alerta(s)%s' % (
            '  |  '.join(rede.get('FaixasDescricao') or rede['Faixas']) or '-', cor('1', str(rede['Pontuacao'])), len(rede['Dispositivos']), rs['Critico'], rs['Alerta'],
            ' (cancelada)' if rede.get('Cancelada') else ''))
        print('  %d endereço(s) verificados, %d responderam além desta máquina (ping %d, portas TCP %d, ARP %d) em %s s' % (
            rede.get('EnderecosVerificados', 0), rede.get('Responderam', 0), rede.get('PorPing', 0), rede.get('PorPortas', 0), rede.get('PorArp', 0),
            int(rede.get('Segundos') or 0)))
        print(cor('1', '-' * 78))
        print('  %-15s %-26s %-24s %s' % ('IP', 'Nome', 'Tipo', 'Portas'))
        for d in rede['Dispositivos']:
            nome = (d.get('Nome') or d.get('Fabricante') or '')[:26]
            tipo = (d.get('Tipo') or '')[:24]
            portas = ','.join(str(x) for x in d['Portas'][:12]) + ('...' if len(d['Portas']) > 12 else '')
            marca = cor('31', '!') if d.get('Pior') == 'Critico' else (cor('33', '!') if d.get('Pior') == 'Alerta' else ' ')
            print(' %s%-15s %-26s %-24s %s' % (marca, d['IP'], nome, tipo, portas or 'nenhuma porta aberta'))
            for x in d.get('Achados', []):
                if x.get('Status') in ('Critico', 'Alerta'):
                    print('       %s %s' % (rot.get(x['Status'], x['Status']), x['Titulo']))
        if rede['Achados']:
            print()
        for a in rede['Achados']:
            print(' %s %s' % (rot.get(a['Status'], a['Status']), a['Titulo']))
            if a.get('Hosts'):
                print(_quebrar('Onde: ' + ', '.join(a['Hosts'][:15]) + (' e mais %d' % (len(a['Hosts']) - 15) if len(a['Hosts']) > 15 else ''), '          '))
            if a.get('Recomendacao'):
                print(_quebrar('Recomendação: ' + a['Recomendacao'], '          '))
        for av in rede.get('Avisos', [])[:10]:
            print('  aviso: ' + av)
    print(cor('1', linha))


def analisar(a):
    """Roda a verificação completa e a análise da rede só lendo, mostra no terminal, envia para a Central e sai."""
    global ANALISE
    ANALISE = True
    cfg = carregar_config()
    cfg['Cliente'] = (a.cliente or cfg.get('Cliente') or socket.gethostname())[:80]
    cfg['ProtecaoAutomatica'] = False
    cfg['Central'] = {'Url': (a.url or '').strip().rstrip('/'), 'Token': (a.token or '').strip(), 'Pin': (a.pin or '').strip()}
    salvar_config(cfg)
    print('Mais Detect %s - cliente de análise (só leitura: nada nesta máquina ou na rede é alterado)' % VERSAO)
    print('Cliente: %s   Máquina: %s' % (cfg['Cliente'], socket.gethostname()))
    print('[1/3] Verificando esta máquina (atualizações, SSH, contas, firewall, portas, kernel, arquivos)...')
    sys.stdout.flush()
    r = verificar(True)
    rede = None
    if not a.sem_rede:
        faixas = [f for f in re.split(r'[\s,;]+', a.faixas or '') if f] or faixas_sugeridas()
        if not faixas:
            print('[2/3] Análise da rede: não achei rede privada nesta máquina (use --faixas 192.168.0.0/24).')
        else:
            print('[2/3] Analisando a rede %s (pode levar alguns minutos, Ctrl+C encerra só esta etapa)...' % ', '.join(faixas))
            sys.stdout.flush()
            REDE.rodando, REDE.cancelar = True, False
            fim = threading.Event()

            def mostrar():
                ult = None
                while not fim.wait(5):
                    txt = '      %3d%%  %s' % (REDE.progresso, REDE.etapa)
                    if txt != ult:
                        print(txt)
                        sys.stdout.flush()
                        ult = txt
            threading.Thread(target=mostrar, daemon=True).start()
            try:
                rede = analisar_rede(faixas, cfg['Cliente'])
            except KeyboardInterrupt:
                REDE.cancelar = True
                print('      cancelando...')
                try:
                    rede = analisar_rede(faixas, cfg['Cliente'])
                except KeyboardInterrupt:
                    rede = None
            except Exception as ex:
                print('      falhou: %s' % ex)
            fim.set()
            REDE.rodando = False
            if rede:
                gravar_json(ARQ_REDE, rede)
    else:
        print('[2/3] Análise da rede pulada (--sem-rede).')
    relatorio_terminal(r, rede)
    if a.json:
        m = montar_envio()
        with open(a.json, 'w', encoding='utf-8') as f:
            json.dump(m[0] if m else r, f, ensure_ascii=False, indent=1)
        print('Resultado salvo em %s' % a.json)
    if not cfg['Central']['Url'] or not cfg['Central']['Token']:
        print('[3/3] Central não configurada: resultado só mostrado aqui.')
        return 0
    print('[3/3] Enviando para a Central %s ...' % cfg['Central']['Url'])
    sys.stdout.flush()
    ok, msg = enviar_central(True)
    print(('      ' + msg) if ok else ('      Não consegui enviar: ' + msg))
    return 0 if ok else 2


def principal():
    import argparse
    ap = argparse.ArgumentParser(description='Mais Detect para Linux ' + VERSAO)
    sub = ap.add_subparsers(dest='acao')
    sub.add_parser('servico')
    sub.add_parser('verificar')
    c = sub.add_parser('configurar')
    c.add_argument('--cliente', default='')
    c.add_argument('--url', default=None)
    c.add_argument('--token', default=None)
    c.add_argument('--porta', type=int, default=0)
    sub.add_parser('enviar')
    sub.add_parser('status')
    sub.add_parser('remover-protecao')
    an = sub.add_parser('analisar', help='só lê a máquina e a rede, mostra o resultado, envia para a Central e sai')
    an.add_argument('--cliente', default=os.environ.get('MD_CLIENTE', ''))
    an.add_argument('--url', default=os.environ.get('MD_URL', ''))
    an.add_argument('--token', default=os.environ.get('MD_TOKEN', ''))
    an.add_argument('--pin', default=os.environ.get('MD_PIN', ''))
    an.add_argument('--faixas', default='', help='faixas de rede separadas por vírgula (padrão: as redes desta máquina)')
    an.add_argument('--sem-rede', action='store_true', help='não analisa a rede, só esta máquina')
    an.add_argument('--json', default='', help='também salva o resultado neste arquivo')
    a = ap.parse_args()
    if a.acao == 'analisar' and not os.environ.get('MD_VAR'):
        # Roda numa pasta temporária, que é apagada no fim: nada fica instalado
        import tempfile

        tmp = tempfile.mkdtemp(prefix='maisdetect-')
        env = dict(os.environ, MD_ETC=os.path.join(tmp, 'etc'), MD_VAR=os.path.join(tmp, 'var'), MD_ANALISE='1')
        try:
            cod = subprocess.call([sys.executable, os.path.abspath(__file__)] + sys.argv[1:], env=env)
        except KeyboardInterrupt:
            cod = 130
        shutil.rmtree(tmp, ignore_errors=True)
        sys.exit(cod)
    if a.acao != 'status' and not eh_root():
        print('Rode como root (sudo).')
        sys.exit(1)
    os.makedirs(DIR_VAR, exist_ok=True)
    if a.acao == 'analisar':
        os.makedirs(DIR_ETC, exist_ok=True)
        sys.exit(analisar(a))
    if a.acao == 'servico':
        servico()
    elif a.acao == 'verificar':
        r = verificar(True)
        print('Mais Detect %s - %s / %s - pontuação %d' % (VERSAO, r['Cliente'], r['Maquina'], r['Pontuacao']))
        for x in r['Achados']:
            if x['Status'] in ('Critico', 'Alerta', 'Erro'):
                print('  [%s] %s: %s' % (x['Status'], x['Item'], x['Detalhe']))
    elif a.acao == 'configurar':
        cfg = carregar_config()
        if a.cliente:
            cfg['Cliente'] = a.cliente.strip()[:80]
        if a.url is not None:
            url = a.url.strip().rstrip('/')
            if url and not re.match(r'^(https://|http://(localhost|127\.0\.0\.1)(:|/|$))', url):
                print('O endereço do Central precisa ser https://')
                sys.exit(1)
            cfg['Central']['Url'] = url
        if a.token is not None:
            if a.token and not re.match(r'^md_[A-Za-z0-9_-]{20,}$', a.token.strip()):
                print('Token inválido.')
                sys.exit(1)
            cfg['Central']['Token'] = a.token.strip()
        if a.porta:
            cfg['Porta'] = a.porta
        salvar_config(cfg)
        print('Configuração salva em %s' % ARQ_CONFIG)
    elif a.acao == 'enviar':
        if not os.path.exists(ARQ_ESTADO):
            verificar(False)
        ok, msg = enviar_central(True)
        print(msg)
        sys.exit(0 if ok else 1)
    elif a.acao == 'status':
        cfg = carregar_config()
        st = status_protecao(cfg)
        e = ler_json(ARQ_ESTADO, {}) or {}
        print('Mais Detect %s - cliente %s' % (VERSAO, cfg['Cliente']))
        print('Última verificação: %s (pontuação %s)' % (e.get('DataColeta', 'nunca'), e.get('Pontuacao', '-')))
        print('Proteção: %s, monitor %s, %d IP(s) bloqueados, firewall %s' % ('ligada' if st['Instalada'] else 'desligada',
              'rodando' if st['Sentinela']['Rodando'] else 'parado', st['BloqueiosAtivos'], st['Firewall']))
        print('Central: %s' % (cfg['Central'].get('Url') or 'não configurado'))
    elif a.acao == 'remover-protecao':
        FIREWALL.remover()
        cfg = carregar_config()
        cfg['ProtecaoAutomatica'] = False
        salvar_config(cfg)
        print('Regras de firewall do Mais Detect removidas e proteção desligada.')
    else:
        ap.print_help()


LOGO = '__LOGO_DADOS__'

PAINEL_HTML = r'''__PAINEL__'''

if __name__ == '__main__':
    principal()
