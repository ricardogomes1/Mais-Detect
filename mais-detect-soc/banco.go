package main

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const esquema = `
CREATE TABLE IF NOT EXISTS clientes(id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE COLLATE NOCASE, criado INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS entradas(hash TEXT PRIMARY KEY, cliente INTEGER NOT NULL REFERENCES clientes(id) ON DELETE CASCADE, expira INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS maquinas(id INTEGER PRIMARY KEY, cliente INTEGER NOT NULL REFERENCES clientes(id) ON DELETE CASCADE, guid TEXT NOT NULL,
  nome TEXT NOT NULL, chave TEXT NOT NULL UNIQUE, versao TEXT NOT NULL DEFAULT '', criada INTEGER NOT NULL, ultimo INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT '',
  pulso TEXT NOT NULL DEFAULT '{}', estado TEXT NOT NULL DEFAULT '', estadohash TEXT NOT NULL DEFAULT '', estadoem INTEGER NOT NULL DEFAULT 0, UNIQUE(cliente, guid));
CREATE TABLE IF NOT EXISTS eventos(id INTEGER PRIMARY KEY AUTOINCREMENT, maquina INTEGER NOT NULL, eid TEXT NOT NULL, quando INTEGER NOT NULL, regra INTEGER NOT NULL,
  tipo TEXT NOT NULL, grav INTEGER NOT NULL, acao TEXT NOT NULL, msg TEXT NOT NULL, origem TEXT NOT NULL, usuario TEXT NOT NULL, incidente INTEGER NOT NULL DEFAULT 0, UNIQUE(maquina, eid));
CREATE INDEX IF NOT EXISTS ev_quando ON eventos(quando);
CREATE INDEX IF NOT EXISTS ev_maquina ON eventos(maquina, id);
CREATE INDEX IF NOT EXISTS ev_grav ON eventos(id) WHERE grav >= 2;
CREATE TABLE IF NOT EXISTS medidas(maquina INTEGER NOT NULL, hora INTEGER NOT NULL, n INTEGER NOT NULL, cpu REAL NOT NULL, cpumax REAL NOT NULL, ram REAL NOT NULL, rammax REAL NOT NULL, disco REAL NOT NULL DEFAULT 0, enviado INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(maquina, hora)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS usuarios(id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE COLLATE NOCASE, admin INTEGER NOT NULL, senha TEXT NOT NULL DEFAULT '', segredo TEXT NOT NULL, passo INTEGER NOT NULL DEFAULT 0,
  convite TEXT NOT NULL DEFAULT '', conviteate INTEGER NOT NULL DEFAULT 0, criado INTEGER NOT NULL, entrou INTEGER NOT NULL DEFAULT 0, desvio INTEGER NOT NULL DEFAULT 0, refaz INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reservas(usuario INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE, hash TEXT NOT NULL, PRIMARY KEY(usuario, hash)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ordens(id INTEGER PRIMARY KEY, maquina INTEGER NOT NULL, tipo TEXT NOT NULL, alvo TEXT NOT NULL, par TEXT NOT NULL, motivo TEXT NOT NULL, usuario TEXT NOT NULL, criada INTEGER NOT NULL,
  entregue INTEGER NOT NULL DEFAULT 0, noticia INTEGER NOT NULL DEFAULT 0, fim INTEGER NOT NULL DEFAULT 0, estado TEXT NOT NULL, texto TEXT NOT NULL DEFAULT '', progresso INTEGER NOT NULL DEFAULT 0, dados TEXT NOT NULL DEFAULT '', incidente INTEGER NOT NULL DEFAULT 0, lote INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS or_maquina ON ordens(maquina, id);
CREATE INDEX IF NOT EXISTS or_ativas ON ordens(id) WHERE fim = 0;
CREATE TABLE IF NOT EXISTS incidentes(id INTEGER PRIMARY KEY AUTOINCREMENT, cliente INTEGER NOT NULL, maquina INTEGER NOT NULL, grav INTEGER NOT NULL, regra INTEGER NOT NULL, tipo TEXT NOT NULL, msg TEXT NOT NULL, origem TEXT NOT NULL, usuario TEXT NOT NULL,
  dono TEXT NOT NULL DEFAULT '', estado TEXT NOT NULL, resultado TEXT NOT NULL DEFAULT '', aberto INTEGER NOT NULL, ultimo INTEGER NOT NULL, fim INTEGER NOT NULL DEFAULT 0, alertas INTEGER NOT NULL DEFAULT 0, maquinas INTEGER NOT NULL DEFAULT 1, passos TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS in_abertos ON incidentes(id) WHERE fim = 0;
CREATE TABLE IF NOT EXISTS notas(id INTEGER PRIMARY KEY, incidente INTEGER NOT NULL, quando INTEGER NOT NULL, usuario TEXT NOT NULL, texto TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS no_incidente ON notas(incidente, id);
CREATE TABLE IF NOT EXISTS silencios(id INTEGER PRIMARY KEY, maquina INTEGER NOT NULL, regra INTEGER NOT NULL, tipo TEXT NOT NULL, quem TEXT NOT NULL, quando INTEGER NOT NULL, UNIQUE(maquina, regra, tipo));
CREATE TABLE IF NOT EXISTS auditoria(id INTEGER PRIMARY KEY, quando INTEGER NOT NULL, usuario TEXT NOT NULL, ip TEXT NOT NULL, texto TEXT NOT NULL);
`

type Banco struct {
	w, r    *sql.DB // uma conexão grava, poucas leem
	arquivo string
}

func abrirBanco(pasta string) (*Banco, error) {
	arq := filepath.Join(pasta, "soc.db")
	abre := func(n int, extra string) (*sql.DB, error) {
		v := url.Values{}
		for _, p := range []string{"busy_timeout(10000)", "cache_size(-4000)", "foreign_keys(1)", "synchronous(FULL)", "temp_store(FILE)"} {
			v.Add("_pragma", p)
		}
		if extra != "" {
			for _, p := range strings.Split(extra, ";") {
				v.Add("_pragma", p)
			}
		}
		v.Set("_txlock", "immediate")
		d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(arq)+"?"+v.Encode())
		if err != nil {
			return nil, err
		}
		d.SetMaxOpenConns(n)
		d.SetConnMaxIdleTime(time.Minute)
		return d, d.Ping()
	}
	w, err := abre(1, "journal_mode(WAL);journal_size_limit(16777216)")
	if err != nil {
		return nil, fmt.Errorf("banco de dados: %w", err)
	}
	w.SetConnMaxIdleTime(0)
	if _, err := w.Exec(esquema); err != nil {
		w.Close()
		return nil, fmt.Errorf("tabelas do banco: %w", err)
	}
	// Colunas que os bancos das versões anteriores não têm
	for _, c := range [][3]string{{"usuarios", "desvio", "INTEGER"}, {"usuarios", "refaz", "INTEGER"}, {"medidas", "disco", "REAL"}, {"medidas", "enviado", "INTEGER"}, {"eventos", "incidente", "INTEGER"}, {"ordens", "incidente", "INTEGER"}, {"ordens", "lote", "INTEGER"}} {
		n := 0
		w.QueryRow("SELECT count(*) FROM pragma_table_info('" + c[0] + "') WHERE name = '" + c[1] + "'").Scan(&n)
		if n == 0 {
			if _, err := w.Exec("ALTER TABLE " + c[0] + " ADD COLUMN " + c[1] + " " + c[2] + " NOT NULL DEFAULT 0"); err != nil {
				w.Close()
				return nil, fmt.Errorf("tabelas do banco: %w", err)
			}
		}
	}
	if _, err := w.Exec("CREATE INDEX IF NOT EXISTS ev_incidente ON eventos(incidente, id) WHERE incidente > 0; CREATE INDEX IF NOT EXISTS or_incidente ON ordens(incidente, id) WHERE incidente > 0; CREATE INDEX IF NOT EXISTS or_lote ON ordens(lote) WHERE lote > 0;"); err != nil {
		w.Close()
		return nil, fmt.Errorf("tabelas do banco: %w", err)
	}
	r, err := abre(3, "query_only(1)")
	if err != nil {
		w.Close()
		return nil, err
	}
	return &Banco{w: w, r: r, arquivo: arq}, nil
}

func (b *Banco) fechar() { b.r.Close(); b.w.Close() }

// Espaço realmente ocupado (páginas livres são reaproveitadas).
func (b *Banco) usadoMB() float64 {
	var pag, livre, tam int64
	b.r.QueryRow("PRAGMA page_count").Scan(&pag)
	b.r.QueryRow("PRAGMA freelist_count").Scan(&livre)
	b.r.QueryRow("PRAGMA page_size").Scan(&tam)
	return float64((pag-livre)*tam) / 1048576
}

// Apaga o que venceu e, se passar do teto de disco, os eventos mais antigos. Em lotes, para não travar quem está gravando.
func (b *Banco) limpar(dias, tetoMB int) (int64, error) {
	var total int64
	agora := time.Now()
	apaga := func(q string, a ...any) (int64, error) {
		r, err := b.w.Exec(q, a...)
		if err != nil {
			return 0, err
		}
		n, _ := r.RowsAffected()
		total += n
		return n, nil
	}
	corte := agora.AddDate(0, 0, -dias).UnixMilli()
	for {
		n, err := apaga("DELETE FROM eventos WHERE id IN (SELECT id FROM eventos WHERE quando < ? LIMIT 2000)", corte)
		if err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := apaga("DELETE FROM medidas WHERE hora < ?", agora.AddDate(0, 0, -30).Unix()/3600); err != nil {
		return total, err
	}
	apaga("UPDATE ordens SET dados = '' WHERE dados <> '' AND id < ?", corte)
	umAno := agora.AddDate(-1, 0, 0).UnixMilli()
	apaga("DELETE FROM ordens WHERE id < ?", umAno)
	apaga("DELETE FROM notas WHERE quando < ?", umAno)
	apaga("DELETE FROM incidentes WHERE fim > 0 AND fim < ?", umAno)
	apaga("DELETE FROM auditoria WHERE quando < ?", agora.AddDate(-1, 0, 0).UnixMilli())
	apaga("DELETE FROM entradas WHERE expira < ?", agora.UnixMilli())
	for i := 0; i < 10000 && b.usadoMB() > float64(tetoMB)*0.95; i++ {
		n, err := apaga("DELETE FROM eventos WHERE id IN (SELECT id FROM eventos ORDER BY id LIMIT 2000)")
		if err != nil {
			return total, err
		}
		if n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return total, nil
}

// Cópia do dia, inteira e utilizável. Guarda as 3 últimas.
func (b *Banco) backup(pasta string) error {
	if err := os.MkdirAll(pasta, 0o700); err != nil {
		return err
	}
	dest := filepath.Join(pasta, "soc-"+time.Now().Format("2006-01-02")+".db")
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	tmp := dest + ".parcial"
	os.Remove(tmp)
	// Conexão só para a cópia: as de leitura não podem criar arquivo e a de gravação não pode parar.
	d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(b.arquivo)+"?_pragma=busy_timeout(10000)&_pragma=cache_size(-4000)&_pragma=temp_store(FILE)")
	if err != nil {
		return err
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec("VACUUM INTO ?", tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	velhos, _ := filepath.Glob(filepath.Join(pasta, "soc-????-??-??.db"))
	sort.Strings(velhos)
	for len(velhos) > 3 {
		os.Remove(velhos[0])
		velhos = velhos[1:]
	}
	return nil
}
