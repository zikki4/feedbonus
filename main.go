package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var db *pgxpool.Pool

type Session struct {
	UserID        int
	Username      string
	Role          string
	PointOfSaleID int
	ExpiresAt     time.Time
}

type App struct {
	sessions map[string]*Session
	mu       sync.RWMutex
}

type User struct {
	ID            int
	Username      string
	PasswordHash  string
	Role          string
	PointOfSaleID int
}

type Client struct {
	ID            int64
	CardCode      string
	FullName      string
	Phone         string
	CurrentPoints int
	DiscountMode  string // "standard" or "fixed"
	FixedRate     int    // баллов за 1 кг при fixed mode
}

type Transaction struct {
	CreatedAt    time.Time
	Type         string
	PointsAmount int
	KgAmount     int
	Username     string
}

// Структура для отображения логов
type LogEntry struct {
	CreatedAt time.Time
	Username  string
	PointID   int
	Action    string
	Target    string // ID клиента
	Field     string
	OldVal    string
	NewVal    string
	IP        string
}

func main() {
	db = initDB()
	defer db.Close()

	if err := initUsers(); err != nil {
		log.Fatalf("failed to init users: %v", err)
	}

	app := &App{
		sessions: make(map[string]*Session),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/health/db", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			log.Printf("database ping error: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","db":"ok"}`))
	})

	mux.HandleFunc("/login", app.handleLogin)
	mux.HandleFunc("/logout", app.handleLogout)
	mux.HandleFunc("/", app.withAuth(app.handleHome))
	mux.HandleFunc("/clients/new", app.withAdmin(app.handleClientNew))
	mux.HandleFunc("/export/clients", app.withAdmin(app.handleExportClients))
	mux.HandleFunc("/logs", app.withAdmin(app.handleLogs)) // НОВЫЙ МАРШРУТ
	mux.HandleFunc("/stats", app.withAdmin(app.handleStats))
	mux.HandleFunc("/my-stats", app.withAuth(app.handleMyStats))
	mux.HandleFunc("/clients/view", app.withAuth(app.handleClientView))

	server := &http.Server{
		Addr:         ":8080",
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Println("Starting server on :8080")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

func initDB() *pgxpool.Pool {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatalf("failed to create db pool: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("failed to ping database: %v", err)
	}
	log.Println("Connected to PostgreSQL")
	return pool
}

func initUsers() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		log.Println("Users already exist, skipping init")
		return nil
	}
	adminPassword := os.Getenv("ADMIN_PASSWORD")
	sellerPassword := os.Getenv("SELLER_PASSWORD")
	if adminPassword == "" || sellerPassword == "" {
		return fmt.Errorf("ADMIN_PASSWORD or SELLER_PASSWORD is not set")
	}
	adminHash, err := bcrypt.GenerateFromPassword([]byte(adminPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash admin password: %w", err)
	}
	sellerHash, err := bcrypt.GenerateFromPassword([]byte(sellerPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash seller password: %w", err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO users (username, password_hash, role, full_name, point_of_sale_id) VALUES ($1, $2, $3, $4, $5)`, "admin", string(adminHash), "admin", "Администратор", 1)
	if err != nil {
		return fmt.Errorf("insert admin: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO users (username, password_hash, role, full_name, point_of_sale_id) VALUES ($1, $2, $3, $4, $5)`, "seller", string(sellerHash), "seller", "Продавец точки 2", 2)
	if err != nil {
		return fmt.Errorf("insert seller: %w", err)
	}
	return tx.Commit(ctx)
}

func (a *App) withAuth(next func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := a.getSessionFromRequest(r)
		if sess == nil || time.Now().After(sess.ExpiresAt) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r, sess)
	}
}

func (a *App) withAdmin(next func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return a.withAuth(func(w http.ResponseWriter, r *http.Request, sess *Session) {
		if sess.Role != "admin" {
			http.Error(w, "Доступ запрещён", http.StatusForbidden)
			return
		}
		next(w, r, sess)
	})
}

func (a *App) renderHome(w http.ResponseWriter, sess *Session, client *Client, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	adminLink := ""
	if sess.Role == "admin" {
		adminLink = `
      <div class="mt-3">
        <a href="/clients/new" class="btn btn-success btn-sm">Добавить клиента</a>
        <a href="/export/clients" class="btn btn-outline-secondary btn-sm ms-2">Выгрузить (CSV)</a>
        <a href="/logs" class="btn btn-outline-dark btn-sm ms-2">Журнал</a>
        <a href="/stats" class="btn btn-outline-primary btn-sm ms-2">Статистика</a>
      </div>`
	} else {
		// Для продавцов и других ролей — ссылка на личную статистику
		adminLink = `
      <div class="mt-3">
        <a href="/my-stats" class="btn btn-outline-primary btn-sm">Моя статистика</a>
      </div>`
	}

	msgHTML := ""
	if message != "" {
		msgHTML = fmt.Sprintf(`<div class="alert alert-info mt-3">%s</div>`, htmlEscape(message))
	}

	clientHTML := ""
	if client != nil {
		clientHTML = fmt.Sprintf(`
      <div class="card shadow-sm">
        <div class="card-body">
          <h2 class="h5">Найденный клиент</h2>
          <ul class="list-unstyled mb-3">
            <li><strong>ID:</strong> %d</li>
            <li><strong>ФИО:</strong> %s</li>
            <li><strong>Код карты:</strong> %s</li>
            <li><strong>Телефон:</strong> %s</li>
            <li><strong>Баллы:</strong> %d</li>
          </ul>
          <a href="/clients/view?id=%d" class="btn btn-outline-primary btn-sm">Открыть карточку клиента</a>
        </div>
      </div>
`, client.ID, htmlEscape(client.FullName), htmlEscape(client.CardCode), htmlEscape(client.Phone), client.CurrentPoints, client.ID)
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Система скидок</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
   <div class="bg-dark text-white small">
    <div class="container-fluid d-flex justify-content-between align-items-center py-1">
      <span>
        Пользователь: <strong>%s</strong> <span class="text-secondary">|</span> %s <span class="text-secondary">|</span> Точка %d
      </span>
      <a class="btn btn-outline-light btn-sm" href="/logout">Выйти</a>
    </div>
  </div>
  <div class="container py-4">
    %s
    %s
       <div class="row">
      <div class="col-md-6 mb-4">
        <div class="card shadow-sm mb-4">
          <div class="card-body">
            <h2 class="h5">Сканирование QR-кода</h2>
            <button type="button" id="btn-scan-qr" class="btn btn-outline-secondary mb-2">Сканировать QR</button>
            <div id="qr-reader" style="width:300px; max-width:100%%; display:none;"></div>
          </div>
        </div>
        <div class="card shadow-sm">
          <div class="card-body">
            <h2 class="h5">Поиск клиента</h2>
            <form method="post" action="/">
              <div class="mb-3">
                <label class="form-label">Код карты</label>
                <!-- по умолчанию C -->
                <input type="text" name="card_code" class="form-control" placeholder="Например, C000001" value="C">
              </div>
              <div class="mb-3">
                <label class="form-label">Телефон</label>
                <!-- по умолчанию +7 -->
                <input type="text" name="phone" class="form-control" placeholder="+7..." value="+7">
              </div>
              <button type="submit" class="btn btn-primary">Найти</button>
            </form>
          </div>
        </div>
      </div>
      <div class="col-md-6 mb-4">%s</div>
    </div>
  </div>
  <script src="https://unpkg.com/html5-qrcode@2.3.8"></script>
  <script>
    (function() {
      let qrScanner = null;
      const btn = document.getElementById("btn-scan-qr");
      const qrDiv = document.getElementById("qr-reader");
      const cardInput = document.querySelector('input[name="card_code"]');
      if (!btn || !qrDiv || !cardInput) return;
      btn.addEventListener("click", function() {
        if (qrScanner) {
          qrScanner.stop().then(function() {
            qrScanner.clear(); qrScanner = null; qrDiv.style.display = "none"; btn.textContent = "Сканировать QR";
          }); return;
        }
        qrDiv.style.display = "block"; btn.textContent = "Остановить";
        qrScanner = new Html5Qrcode("qr-reader");
        qrScanner.start({ facingMode: "environment" }, { fps: 10, qrbox: 250 }, function(decodedText) {
            cardInput.value = decodedText;
            qrScanner.stop().then(function() {
              qrScanner.clear(); qrScanner = null; qrDiv.style.display = "none"; btn.textContent = "Сканировать QR";
              if (cardInput.form) cardInput.form.submit();
            });
        }).catch(function(err) { alert("Ошибка камеры: " + err); qrDiv.style.display = "none"; });
      });
    })();
  </script>
</body>
</html>
`, sess.Username, sess.Role, sess.PointOfSaleID, adminLink, msgHTML, clientHTML)
}

func (a *App) handleHome(w http.ResponseWriter, r *http.Request, sess *Session) {
	switch r.Method {
	case http.MethodGet:
		// Просто показываем главную страницу без результатов
		a.renderHome(w, sess, nil, "")
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			a.renderHome(w, sess, nil, "Ошибка обработки формы")
			return
		}

		cardCode := strings.TrimSpace(r.FormValue("card_code"))
		phone := strings.TrimSpace(r.FormValue("phone"))

		// Обработка наших автоподстановок:
		// если пользователь НИЧЕГО не вводил, а оставил только "C" или "+7", считаем поле пустым.
		if cardCode == "C" {
			cardCode = ""
		}
		if phone == "+7" {
			phone = ""
		}

		if cardCode == "" && phone == "" {
			a.renderHome(w, sess, nil, "Введите код карты или телефон")
			return
		}

		client, err := searchClient(r.Context(), cardCode, phone)
		if err != nil {
			log.Printf("search client error: %v", err)
			a.renderHome(w, sess, nil, "Ошибка базы данных")
			return
		}
		if client == nil {
			a.renderHome(w, sess, nil, "Клиент не найден")
			return
		}

		// Если клиент найден — сразу переходим на страницу клиента
		http.Redirect(w, r, fmt.Sprintf("/clients/view?id=%d", client.ID), http.StatusSeeOther)
		return

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *App) handleClientNew(w http.ResponseWriter, r *http.Request, sess *Session) {
	if r.Method == http.MethodGet {
		a.renderClientNewForm(w, "", "", "", "")
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			a.renderClientNewForm(w, "Ошибка формы", "", "", "")
			return
		}
		fullName := strings.TrimSpace(r.FormValue("full_name"))
		cardCode := strings.TrimSpace(r.FormValue("card_code"))
		phone := strings.TrimSpace(r.FormValue("phone"))
		if fullName == "" || cardCode == "" || phone == "" {
			a.renderClientNewForm(w, "Заполните все поля", fullName, cardCode, phone)
			return
		}

		// Флаги согласий: чекбокс передаёт значение только если он отмечен.
		smsConsent := r.FormValue("consent_sms") != ""
		callsConsent := r.FormValue("consent_calls") != ""
		socialConsent := r.FormValue("consent_social") != ""

		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var id int64
		err := db.QueryRow(ctx, `
            INSERT INTO clients (card_code, full_name, phone_number, consent_sms, consent_calls, consent_social)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id
        `, cardCode, fullName, phone, smsConsent, callsConsent, socialConsent).Scan(&id)
		if err != nil {
			if strings.Contains(err.Error(), "duplicate key value") {
				a.renderClientNewForm(w, "Код карты или телефон заняты", fullName, cardCode, phone)
				return
			}
			a.renderClientNewForm(w, "Ошибка БД", fullName, cardCode, phone)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/clients/view?id=%d", id), http.StatusSeeOther)
	}
}

func (a *App) renderClientNewForm(w http.ResponseWriter, errorMsg, fullName, cardCode, phone string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	errHTML := ""
	if errorMsg != "" {
		errHTML = fmt.Sprintf(`<div class="alert alert-danger">%s</div>`, htmlEscape(errorMsg))
	}

	// Автозаполнение префиксов, если поле пустое
	if cardCode == "" {
		cardCode = "C"
	}
	if phone == "" {
		phone = "+7"
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Новый клиент</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
  <div class="container py-4">
    <div class="row justify-content-center">
      <div class="col-md-6">
        <div class="card shadow-sm">
          <div class="card-body">
            <h1 class="h5 mb-3">Добавление нового клиента</h1>
            %s
            <form method="post" action="/clients/new">
              <div class="mb-3">
                <label class="form-label">ФИО</label>
                <input type="text" name="full_name" value="%s" required class="form-control">
              </div>
              <div class="mb-3">
                <label class="form-label">Код карты</label>
                <input type="text" name="card_code" value="%s" required class="form-control">
              </div>
              <div class="mb-3">
                <label class="form-label">Телефон</label>
                <input type="text" name="phone" value="%s" required class="form-control">
              </div>

              <hr class="my-3">
              <h2 class="h6 mb-2">Согласия клиента</h2>
              <div class="form-check">
                <input class="form-check-input" type="checkbox" id="consent_sms" name="consent_sms" value="1">
                <label class="form-check-label" for="consent_sms">Согласен на SMS-рассылку</label>
              </div>
              <div class="form-check">
                <input class="form-check-input" type="checkbox" id="consent_calls" name="consent_calls" value="1">
                <label class="form-check-label" for="consent_calls">Согласен на звонки</label>
              </div>
              <div class="form-check mb-3">
                <input class="form-check-input" type="checkbox" id="consent_social" name="consent_social" value="1">
                <label class="form-check-label" for="consent_social">Согласен на сообщения в соцсетях</label>
              </div>

              <div class="d-grid">
                <button type="submit" class="btn btn-primary">Создать</button>
              </div>
            </form>
            <a href="/" class="btn btn-link mt-3">На главную</a>
          </div>
        </div>
      </div>
    </div>
  </div>
</body>
</html>
`, errHTML, htmlEscape(fullName), htmlEscape(cardCode), htmlEscape(phone))
}

func (a *App) handleExportClients(w http.ResponseWriter, r *http.Request, sess *Session) {
	filename := fmt.Sprintf("clients-%s.csv", time.Now().Format("2006-01-02_15-04-05"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Write([]byte{0xEF, 0xBB, 0xBF})
	writer := csv.NewWriter(w)
	writer.Comma = ';'

	// Добавили новые колонки в заголовок
	writer.Write([]string{
		"ID",
		"Код карты",
		"ФИО",
		"Телефон",
		"Баллы",
		"СМС",
		"Звонки",
		"Соцсети",
		"Создан",
	})

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	rows, err := db.Query(ctx, `
        SELECT id, card_code, full_name, phone_number, current_points,
               consent_sms, consent_calls, consent_social, created_at
        FROM clients
        ORDER BY id`)
	if err != nil {
		http.Error(w, "DB Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id      int64
			card    string
			name    string
			phone   string
			points  int
			sms     bool
			calls   bool
			social  bool
			created time.Time
		)
		rows.Scan(&id, &card, &name, &phone, &points, &sms, &calls, &social, &created)
		writer.Write([]string{
			strconv.FormatInt(id, 10),
			card,
			name,
			phone,
			strconv.Itoa(points),
			boolToYesNo(sms),
			boolToYesNo(calls),
			boolToYesNo(social),
			created.Format("2006-01-02 15:04:05"),
		})
	}
	writer.Flush()
}

func boolToYesNo(b bool) string {
	if b {
		return "Да"
	}
	return "Нет"
}

// Журнал операций (для админа) с возможностью удаления
func (a *App) handleLogs(w http.ResponseWriter, r *http.Request, sess *Session) {
	// Обработка удаления операции
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err == nil {
			txIDStr := r.FormValue("delete_tx_id")
			if txIDStr != "" {
				txID, err := strconv.ParseInt(txIDStr, 10, 64)
				if err == nil {
					ip, _, _ := net.SplitHostPort(r.RemoteAddr)
					if ip == "" {
						ip = r.RemoteAddr
					}
					ua := r.UserAgent()
					ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
					defer cancel()
					if err := deleteTransaction(ctx, txID, sess, ip, ua); err != nil {
						log.Printf("delete transaction %d error: %v", txID, err)
					}
				}
			}
		}
		http.Redirect(w, r, "/logs", http.StatusSeeOther)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	rows, err := db.Query(ctx, `
        SELECT t.id, t.created_at, u.username, COALESCE(t.point_of_sale_id, 0),
               t.type, t.points_amount, c.id, c.full_name
        FROM transactions t
        JOIN users u ON t.user_id = u.id
        JOIN clients c ON t.client_id = c.id
        ORDER BY t.created_at DESC
        LIMIT 100
    `)
	if err != nil {
		log.Printf("logs query error: %v", err)
		http.Error(w, "DB Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type OpRow struct {
		ID        int64
		CreatedAt time.Time
		Username  string
		PointID   int
		Type      string
		Points    int
		ClientID  int64
		Client    string
	}
	var ops []OpRow
	for rows.Next() {
		var o OpRow
		if err := rows.Scan(&o.ID, &o.CreatedAt, &o.Username, &o.PointID, &o.Type, &o.Points, &o.ClientID, &o.Client); err != nil {
			log.Printf("logs scan error: %v", err)
			http.Error(w, "Ошибка чтения данных", http.StatusInternalServerError)
			return
		}
		ops = append(ops, o)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	tableRows := ""
	for _, o := range ops {
		ptsClass := "text-success fw-bold"
		ptsStr := fmt.Sprintf("+%d", o.Points)
		if o.Points < 0 {
			ptsClass = "text-danger fw-bold"
			ptsStr = fmt.Sprintf("%d", o.Points)
		}

		typeRu := o.Type
		switch o.Type {
		case "accrual_by_kg":
			typeRu = "Начисление по КГ"
		case "accrual_manual":
			typeRu = "Ручное начисление"
		case "redemption":
			typeRu = "Списание"
		}

		tableRows += fmt.Sprintf(`
            <tr>
                <td>%s</td>
                <td>%s <span class="badge bg-light text-dark border">Точка %d</span></td>
                <td><a href="/clients/view?id=%d">ID %d — %s</a></td>
                <td class="%s">%s</td>
                <td>%s</td>
                <td>
                    <form method="post" action="/logs" onsubmit="return confirm('Удалить эту операцию? Баланс клиента будет пересчитан.');">
                        <input type="hidden" name="delete_tx_id" value="%d">
                        <button type="submit" class="btn btn-sm btn-outline-danger">Удалить</button>
                    </form>
                </td>
            </tr>
        `, o.CreatedAt.Format("02.01 15:04"),
			htmlEscape(o.Username), o.PointID,
			o.ClientID, o.ClientID, htmlEscape(o.Client),
			ptsClass, ptsStr,
			typeRu,
			o.ID)
	}

	if tableRows == "" {
		tableRows = `<tr><td colspan="6" class="text-center text-muted">Нет операций</td></tr>`
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Журнал операций</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
  <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container-fluid">
      <a class="navbar-brand" href="/">🔙 На главную</a>
    </div>
  </nav>
  <div class="container py-4">
    <div class="card shadow-sm">
        <div class="card-header bg-white">
            <h4 class="mb-0">📜 Журнал операций (последние 100)</h4>
        </div>
        <div class="table-responsive">
            <table class="table table-striped table-hover align-middle mb-0">
                <thead class="table-light">
                    <tr>
                        <th>Время</th>
                        <th>Кто</th>
                        <th>Клиент</th>
                        <th>Баллы</th>
                        <th>Тип</th>
                        <th>Удалить</th>
                    </tr>
                </thead>
                <tbody>
                    %s
                </tbody>
            </table>
        </div>
    </div>
  </div>
</body>
</html>
`, tableRows)
}

// Страница статистики начислений/списаний за день (только админ)
func (a *App) handleStats(w http.ResponseWriter, r *http.Request, sess *Session) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	// Определяем дату: из параметра ?date=YYYY-MM-DD или сегодня
	dateStr := r.URL.Query().Get("date")
	if dateStr == "" {
		// Сегодня по времени сервера
		dateStr = time.Now().Format("2006-01-02")
	}

	// Парсим дату как локальную
	day, err := time.ParseInLocation("2006-01-02", dateStr, time.Local)
	if err != nil {
		http.Error(w, "Неверный формат даты", http.StatusBadRequest)
		return
	}
	start := day
	end := day.AddDate(0, 0, 1)

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Считаем по каждому пользователю: сколько начислено и списано
	rows, err := db.Query(ctx, `
        SELECT u.username,
               COALESCE(SUM(CASE WHEN t.points_amount > 0 THEN t.points_amount ELSE 0 END), 0) AS accrued,
               COALESCE(SUM(CASE WHEN t.points_amount < 0 THEN -t.points_amount ELSE 0 END), 0) AS redeemed
        FROM transactions t
        JOIN users u ON t.user_id = u.id
        WHERE t.created_at >= $1 AND t.created_at < $2
        GROUP BY u.username
        ORDER BY u.username
    `, start, end)
	if err != nil {
		log.Printf("stats query error: %v", err)
		http.Error(w, "Ошибка базы данных", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type StatRow struct {
		Username string
		Accrued  int
		Redeemed int
	}
	var stats []StatRow
	var totalAccrued, totalRedeemed int

	for rows.Next() {
		var sRow StatRow
		if err := rows.Scan(&sRow.Username, &sRow.Accrued, &sRow.Redeemed); err != nil {
			log.Printf("stats scan error: %v", err)
			http.Error(w, "Ошибка чтения данных", http.StatusInternalServerError)
			return
		}
		stats = append(stats, sRow)
		totalAccrued += sRow.Accrued
		totalRedeemed += sRow.Redeemed
	}

	// Генерируем HTML таблицу
	rowsHTML := ""
	for _, sRow := range stats {
		rowsHTML += fmt.Sprintf(`
        <tr>
          <td>%s</td>
          <td class="text-success fw-bold">%d</td>
          <td class="text-danger fw-bold">%d</td>
        </tr>
    `, htmlEscape(sRow.Username), sRow.Accrued, sRow.Redeemed)
	}
	if len(stats) == 0 {
		rowsHTML = `<tr><td colspan="3" class="text-center text-muted">Нет операций за выбранный день</td></tr>`
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Статистика за день</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
  <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container-fluid">
      <a class="navbar-brand" href="/">🔙 На главную</a>
      <span class="navbar-text text-white ms-2">Статистика начислений и списаний</span>
    </div>
  </nav>

  <div class="container py-4">
    <div class="card shadow-sm mb-3">
      <div class="card-body">
        <form class="row g-2 align-items-center" method="get" action="/stats">
          <div class="col-auto">
            <label for="date" class="col-form-label">Дата:</label>
          </div>
          <div class="col-auto">
            <input type="date" id="date" name="date" value="%s" class="form-control">
          </div>
          <div class="col-auto">
            <button type="submit" class="btn btn-primary">Показать</button>
          </div>
          <div class="col-12 mt-2 text-muted small">
            Период: с 00:00 до 23:59 выбранного дня (по времени сервера).
          </div>
        </form>
      </div>
    </div>

    <div class="card shadow-sm">
      <div class="card-header bg-white">
        <h5 class="mb-0">Операции за %s</h5>
      </div>
      <div class="card-body p-0">
        <div class="table-responsive">
          <table class="table table-striped mb-0 align-middle">
            <thead class="table-light">
              <tr>
                <th>Пользователь</th>
                <th>Начислено баллов</th>
                <th>Списано баллов</th>
              </tr>
            </thead>
            <tbody>
              %s
            </tbody>
            <tfoot class="table-light">
              <tr>
                <th>Итого</th>
                <th class="text-success fw-bold">%d</th>
                <th class="text-danger fw-bold">%d</th>
              </tr>
            </tfoot>
          </table>
        </div>
      </div>
    </div>
  </div>
</body>
</html>
`, htmlEscape(dateStr), htmlEscape(dateStr), rowsHTML, totalAccrued, totalRedeemed)
}

// Личная статистика продавца за день
func (a *App) handleMyStats(w http.ResponseWriter, r *http.Request, sess *Session) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	// Дата: ?date=YYYY-MM-DD или сегодня
	dateStr := r.URL.Query().Get("date")
	if dateStr == "" {
		dateStr = time.Now().Format("2006-01-02")
	}

	day, err := time.ParseInLocation("2006-01-02", dateStr, time.Local)
	if err != nil {
		http.Error(w, "Неверный формат даты", http.StatusBadRequest)
		return
	}
	start := day
	end := day.AddDate(0, 0, 1)

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Суммарно по этому продавцу
	var accrued, redeemed int
	err = db.QueryRow(ctx, `
        SELECT
           COALESCE(SUM(CASE WHEN t.points_amount > 0 THEN t.points_amount ELSE 0 END), 0) AS accrued,
           COALESCE(SUM(CASE WHEN t.points_amount < 0 THEN -t.points_amount ELSE 0 END), 0) AS redeemed
        FROM transactions t
        WHERE t.user_id = $1 AND t.created_at >= $2 AND t.created_at < $3
    `, sess.UserID, start, end).Scan(&accrued, &redeemed)
	if err != nil {
		log.Printf("my stats summary error: %v", err)
		http.Error(w, "Ошибка базы данных", http.StatusInternalServerError)
		return
	}

	// Детализация по клиентам: ВРЕМЯ + ID + ФИО + баллы
	rows, err := db.Query(ctx, `
        SELECT t.created_at, c.id, c.full_name, t.points_amount
        FROM transactions t
        JOIN clients c ON t.client_id = c.id
        WHERE t.user_id = $1 AND t.created_at >= $2 AND t.created_at < $3
        ORDER BY t.created_at
    `, sess.UserID, start, end)
	if err != nil {
		log.Printf("my stats details query error: %v", err)
		http.Error(w, "Ошибка базы данных", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type DetailRow struct {
		Created  time.Time
		ClientID int64
		Client   string
		Points   int
	}

	var accrualDetails []DetailRow
	var redeemDetails []DetailRow

	for rows.Next() {
		var d DetailRow
		if err := rows.Scan(&d.Created, &d.ClientID, &d.Client, &d.Points); err != nil {
			log.Printf("my stats details scan error: %v", err)
			http.Error(w, "Ошибка чтения данных", http.StatusInternalServerError)
			return
		}
		if d.Points > 0 {
			accrualDetails = append(accrualDetails, d)
		} else if d.Points < 0 {
			redeemDetails = append(redeemDetails, d)
		}
	}

	accrRows := ""
	for _, d := range accrualDetails {
		accrRows += fmt.Sprintf(`
            <tr>
              <td>%s</td>
              <td><a href="/clients/view?id=%d">ID %d — %s</a></td>
              <td class="text-success fw-bold">+%d</td>
            </tr>
        `, d.Created.Format("15:04"), d.ClientID, d.ClientID, htmlEscape(d.Client), d.Points)
	}
	if accrRows == "" {
		accrRows = `<tr><td colspan="3" class="text-center text-muted">Нет начислений за выбранный день</td></tr>`
	}

	redRows := ""
	for _, d := range redeemDetails {
		redRows += fmt.Sprintf(`
            <tr>
              <td>%s</td>
              <td><a href="/clients/view?id=%d">ID %d — %s</a></td>
              <td class="text-danger fw-bold">%d</td>
            </tr>
        `, d.Created.Format("15:04"), d.ClientID, d.ClientID, htmlEscape(d.Client), d.Points)
	}
	if redRows == "" {
		redRows = `<tr><td colspan="3" class="text-center text-muted">Нет списаний за выбранный день</td></tr>`
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Моя статистика за день</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
  <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container-fluid">
      <a class="navbar-brand" href="/">🔙 На главную</a>
      <span class="navbar-text text-white ms-2">Моя статистика за день</span>
    </div>
  </nav>

  <div class="container py-4">
    <div class="card shadow-sm mb-3">
      <div class="card-body">
        <form class="row g-2 align-items-center" method="get" action="/my-stats">
          <div class="col-auto">
            <label for="date" class="col-form-label">Дата:</label>
          </div>
          <div class="col-auto">
            <input type="date" id="date" name="date" value="%s" class="form-control">
          </div>
          <div class="col-auto">
            <button type="submit" class="btn btn-primary">Показать</button>
          </div>
          <div class="col-12 mt-2 text-muted small">
            Период: с 00:00 до 23:59 выбранного дня (по времени сервера).
          </div>
        </form>
      </div>
    </div>

    <div class="card shadow-sm mb-3">
      <div class="card-header bg-white">
        <h5 class="mb-0">Итого за %s</h5>
      </div>
      <div class="card-body">
        <div class="row text-center">
          <div class="col-md-6 mb-3">
            <button class="btn btn-outline-success w-100" type="button" data-bs-toggle="collapse" data-bs-target="#myAccrualDetails">
              Начислено: <span class="fw-bold">%d</span> баллов
            </button>
          </div>
          <div class="col-md-6 mb-3">
            <button class="btn btn-outline-danger w-100" type="button" data-bs-toggle="collapse" data-bs-target="#myRedeemDetails">
              Списано: <span class="fw-bold">%d</span> баллов
            </button>
          </div>
        </div>
      </div>
    </div>

    <div class="collapse" id="myAccrualDetails">
      <div class="card shadow-sm mb-3">
        <div class="card-header bg-success text-white">
          Начисления
        </div>
        <div class="card-body p-0">
          <div class="table-responsive">
            <table class="table table-striped mb-0 align-middle">
              <thead class="table-light">
                <tr>
                  <th>Время</th>
                  <th>Клиент</th>
                  <th>Баллы</th>
                </tr>
              </thead>
              <tbody>
                %s
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

    <div class="collapse" id="myRedeemDetails">
      <div class="card shadow-sm mb-3">
        <div class="card-header bg-danger text-white">
          Списания
        </div>
        <div class="card-body p-0">
          <div class="table-responsive">
            <table class="table table-striped mb-0 align-middle">
              <thead class="table-light">
                <tr>
                  <th>Время</th>
                  <th>Клиент</th>
                  <th>Баллы</th>
                </tr>
              </thead>
              <tbody>
                %s
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

  </div>
  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
`, htmlEscape(dateStr), htmlEscape(dateStr), accrued, redeemed, accrRows, redRows)
}

func (a *App) handleClientView(w http.ResponseWriter, r *http.Request, sess *Session) {
	idStr := r.URL.Query().Get("id")
	if idStr == "" {
		http.Error(w, "No ID", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, "Invalid ID", http.StatusBadRequest)
		return
	}
	client, _ := getClientByID(r.Context(), id)
	if client == nil {
		http.NotFound(w, r)
		return
	}
	message := ""
	if r.Method == http.MethodPost {
		r.ParseForm()
		action := r.FormValue("action")
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip == "" {
			ip = r.RemoteAddr
		}
		ua := r.UserAgent()

		switch action {
		case "update_client":
			if sess.Role != "admin" {
				message = "Только админ"
			} else {
				full := strings.TrimSpace(r.FormValue("full_name"))
				code := strings.TrimSpace(r.FormValue("card_code"))
				ph := strings.TrimSpace(r.FormValue("phone"))
				if full == "" || code == "" || ph == "" {
					message = "Заполните все поля"
				} else {
					_, err := updateClientData(r.Context(), id, sess, full, code, ph, ip, ua)
					if err != nil {
						message = "Ошибка обновления (возможно дубль)"
					} else {
						message = "Данные обновлены"
					}
				}
			}
		case "accrual_by_kg":
			kg, _ := strconv.Atoi(r.FormValue("kg_amount"))
			if kg <= 0 {
				message = "Неверный вес"
			} else if client.DiscountMode == "standard" && kg < 25 {
				message = "Надо ввести больше 25 кг"
			} else {
				pts := calculatePointsFromKg(kg, client)
				if pts == 0 {
					message = "Неверный вес"
				} else {
					_, err := applyPointsChange(r.Context(), id, sess, "accrual_by_kg", pts, kg, ip, ua)
					if err != nil {
						message = "Ошибка"
					} else {
						message = fmt.Sprintf("Начислено %d баллов", pts)
					}
				}
			}

		case "accrual_manual":
			pts, _ := strconv.Atoi(r.FormValue("manual_points"))
			if pts <= 0 {
				message = "Неверное число"
			} else {
				_, err := applyPointsChange(r.Context(), id, sess, "accrual_manual", pts, 0, ip, ua)
				if err != nil {
					message = "Ошибка"
				} else {
					message = fmt.Sprintf("Начислено %d баллов", pts)
				}
			}
		case "redemption":
			pts, _ := strconv.Atoi(r.FormValue("redeem_points"))
			if pts <= 0 {
				message = "Неверное число"
			} else {
				_, err := applyPointsChange(r.Context(), id, sess, "redemption", -pts, 0, ip, ua)
				if err != nil {
					message = "Нельзя списать (мало баллов)"
				} else {
					message = fmt.Sprintf("Списано %d баллов", pts)
				}
			}
		case "update_discount":
			if sess.Role != "admin" {
				message = "Только админ"
			} else {
				mode := r.FormValue("discount_mode")
				rate, _ := strconv.Atoi(r.FormValue("fixed_rate"))
				if mode != "standard" && mode != "fixed" {
					message = "Неверный режим"
				} else if mode == "fixed" && rate <= 0 {
					message = "Укажите ставку (баллов за кг)"
				} else {
					if err := updateClientDiscount(r.Context(), id, mode, rate); err != nil {
						message = "Ошибка сохранения"
					} else {
						message = "Режим скидки обновлён"
					}
				}
			}
		}
		// перезагружаем клиента, чтобы показать актуальный баланс/режим
		if fresh, _ := getClientByID(r.Context(), id); fresh != nil {
			client = fresh
		}
	}

	history, _ := getClientHistory(r.Context(), id, 20)

	discountLabel := "Стандартный"
	cardBorder := "border-primary"
	cardHeader := "bg-primary text-white"
	if client.DiscountMode == "fixed" {
		discountLabel = fmt.Sprintf("Фикс. %d бал/кг", client.FixedRate)
		cardBorder = "border-warning"
		cardHeader = "text-dark"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	msgHTML := ""
	if message != "" {
		cls := "alert-info"
		if strings.Contains(message, "Ошибка") || strings.Contains(message, "Нельзя") || strings.Contains(message, "Мало") {
			cls = "alert-danger"
		} else {
			cls = "alert-success"
		}
		msgHTML = fmt.Sprintf(`<div class="alert %s alert-dismissible fade show">%s <button type="button" class="btn-close" data-bs-dismiss="alert"></button></div>`, cls, htmlEscape(message))
	}

	editForm := ""
	if sess.Role == "admin" {
		selStd, selFixed := "", ""
		if client.DiscountMode == "fixed" {
			selFixed = "selected"
		} else {
			selStd = "selected"
		}
		showFixed := "none"
		if client.DiscountMode == "fixed" {
			showFixed = "block"
		}
		editForm = fmt.Sprintf(`
        <div class="card mb-3 shadow-sm border-secondary">
          <div class="card-header bg-secondary text-white"><h2 class="h6 mb-0">✏️ Редактирование</h2></div>
          <div class="card-body">
            <form method="post" action="/clients/view?id=%d">
              <input type="hidden" name="action" value="update_client">
              <div class="mb-2"><label>ФИО</label><input type="text" name="full_name" value="%s" required class="form-control"></div>
              <div class="mb-2"><label>Код</label><input type="text" name="card_code" value="%s" required class="form-control"></div>
              <div class="mb-2"><label>Тел</label><input type="text" name="phone" value="%s" required class="form-control"></div>
              <button type="submit" class="btn btn-secondary w-100 mt-2">Сохранить</button>
            </form>
          </div>
        </div>
        <div class="card mb-3 shadow-sm border-warning">
          <div class="card-header bg-warning text-dark"><h2 class="h6 mb-0">⚙️ Режим скидки по КГ</h2></div>
          <div class="card-body">
            <form method="post" action="/clients/view?id=%d">
              <input type="hidden" name="action" value="update_discount">
              <div class="mb-2">
                <label class="form-label small">Тип скидки</label>
                <select name="discount_mode" class="form-select" onchange="document.getElementById('fixedRateGroup_%d').style.display=this.value==='fixed'?'block':'none'">
                  <option value="standard" %s>Стандартный (по градации КГ)</option>
                  <option value="fixed" %s>Фиксированный (X баллов за кг)</option>
                </select>
              </div>
              <div class="mb-2" id="fixedRateGroup_%d" style="display:%s">
                <label class="form-label small">Баллов за 1 кг</label>
                <input type="number" name="fixed_rate" min="1" value="%d" class="form-control">
              </div>
              <button type="submit" class="btn btn-warning w-100">Сохранить режим</button>
            </form>
          </div>
        </div>`,
			client.ID, htmlEscape(client.FullName), htmlEscape(client.CardCode), htmlEscape(client.Phone),
			client.ID, client.ID, selStd, selFixed, client.ID, showFixed, client.FixedRate)
	}

	histHTML := ""
	if len(history) > 0 {
		rows := ""
		for _, t := range history {
			kg := "-"
			if t.KgAmount > 0 {
				kg = strconv.Itoa(t.KgAmount)
			}
			ptsCls := "text-success fw-bold"
			ptsStr := fmt.Sprintf("+%d", t.PointsAmount)
			if t.PointsAmount < 0 {
				ptsCls = "text-danger fw-bold"
				ptsStr = fmt.Sprintf("%d", t.PointsAmount)
			}
			tStr := t.Type
			if tStr == "accrual_by_kg" {
				tStr = "КГ"
			} else if tStr == "accrual_manual" {
				tStr = "Ручное"
			} else if tStr == "redemption" {
				tStr = "Оплата"
			}
			rows += fmt.Sprintf("<tr><td>%s</td><td>%s</td><td class=\"%s\">%s</td><td>%s</td><td>%s</td></tr>",
				t.CreatedAt.Format("02.01 15:04"), tStr, ptsCls, ptsStr, kg, htmlEscape(t.Username))
		}
		histHTML = fmt.Sprintf(`<div class="card shadow-sm mt-4"><div class="card-header"><h6 class="mb-0">История</h6></div><div class="table-responsive"><table class="table table-striped mb-0"><thead><tr><th>Дата</th><th>Тип</th><th>Баллы</th><th>Кг</th><th>Кто</th></tr></thead><tbody>%s</tbody></table></div></div>`, rows)
	}

	fmt.Fprintf(w, `
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Клиент %s</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
  <style>
    .action-btn { height: 100px; font-size: 1.1rem; font-weight: bold; border-radius: 15px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
    .action-btn:active { transform: scale(0.98); }
    .card { border-radius: 15px; overflow: hidden; }
  </style>
</head>
<body class="bg-light">
  <nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container-fluid">
      <a class="navbar-brand" href="/">🔙 На главную</a>
      <div class="text-white"><a class="btn btn-outline-light btn-sm" href="/logout">Выйти</a></div>
    </div>
  </nav>
  <div class="container py-4">
    %s
    <div class="row">
      <div class="col-lg-4 mb-4">
        <div class="card mb-3 shadow-sm %s">
          <div class="card-header %s text-center py-3" style="%s">
             <h1 class="h3 mb-0">%s</h1>
             <div class="mt-1 opacity-75">ID: %d</div>
          </div>
          <div class="card-body">
            <ul class="list-group list-group-flush">
              <li class="list-group-item d-flex justify-content-between"><span class="text-muted">Код:</span><strong>%s</strong></li>
              <li class="list-group-item d-flex justify-content-between"><span class="text-muted">Тел:</span><strong>%s</strong></li>
              <li class="list-group-item d-flex justify-content-between align-items-center"><span class="text-muted">Баланс:</span><span class="badge bg-success rounded-pill fs-5">%d</span></li>
              <li class="list-group-item d-flex justify-content-between"><span class="text-muted">Скидка:</span><strong>%s</strong></li>
            </ul>
          </div>
        </div>
        %s
      </div>
      <div class="col-lg-8 mb-4">
        <h2 class="h5 mb-3 text-muted">Действия:</h2>
        <div class="row g-2">
            <div class="col-md-4"><button class="btn btn-primary w-100 action-btn" data-bs-toggle="modal" data-bs-target="#mKg">⚖️ По КГ</button></div>
            <div class="col-md-4"><button class="btn btn-success w-100 action-btn" data-bs-toggle="modal" data-bs-target="#mMan">➕ Вручную</button></div>
            <div class="col-md-4"><button class="btn btn-danger w-100 action-btn" data-bs-toggle="modal" data-bs-target="#mRed">💸 Списать</button></div>
        </div>
        %s
      </div>
    </div>
  </div>

  <div class="modal fade" id="mKg"><div class="modal-dialog modal-dialog-centered"><div class="modal-content"><form method="post"><div class="modal-header bg-primary text-white"><h5 class="modal-title">⚖️ Вес</h5><button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button></div><div class="modal-body"><p>Введите вес (кг):</p><input type="number" name="kg_amount" min="1" class="form-control form-control-lg" required></div><div class="modal-footer"><button type="submit" name="action" value="accrual_by_kg" class="btn btn-primary btn-lg">Начислить</button></div></form></div></div></div>
  <div class="modal fade" id="mMan"><div class="modal-dialog modal-dialog-centered"><div class="modal-content"><form method="post"><div class="modal-header bg-success text-white"><h5 class="modal-title">➕ Баллы</h5><button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button></div><div class="modal-body"><p>Кол-во баллов:</p><input type="number" name="manual_points" min="1" class="form-control form-control-lg" required></div><div class="modal-footer"><button type="submit" name="action" value="accrual_manual" class="btn btn-success btn-lg">Начислить</button></div></form></div></div></div>
  <div class="modal fade" id="mRed"><div class="modal-dialog modal-dialog-centered"><div class="modal-content"><form method="post"><div class="modal-header bg-danger text-white"><h5 class="modal-title">💸 Списание</h5><button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button></div><div class="modal-body"><p>Доступно: <strong>%d</strong>. Списать:</p><input type="number" name="redeem_points" min="1" max="%d" class="form-control form-control-lg" required></div><div class="modal-footer"><button type="submit" name="action" value="redemption" class="btn btn-danger btn-lg">Списать</button></div></form></div></div></div>

  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
  <script>
    document.querySelectorAll('.modal').forEach(m => m.addEventListener('shown.bs.modal', () => {
        const i = m.querySelector('input'); if(i) i.focus();
    }));
  </script>
</body>
</html>
`, htmlEscape(client.FullName),
		msgHTML,
		cardBorder, cardHeader, goldenStyle(client.DiscountMode), htmlEscape(client.FullName), client.ID, htmlEscape(client.CardCode), htmlEscape(client.Phone), client.CurrentPoints, discountLabel,
		editForm, histHTML,
		client.CurrentPoints, client.CurrentPoints)
}
func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.showLoginForm(w, r, "")
		return
	}
	r.ParseForm()
	user, err := authenticateUser(r.Context(), r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		a.showLoginForm(w, r, "Неверно")
		return
	}
	sid, sess := a.createSession(user)
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) showLoginForm(w http.ResponseWriter, r *http.Request, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	errH := ""
	if msg != "" {
		errH = fmt.Sprintf(`<div class="alert alert-danger">%s</div>`, msg)
	}
	fmt.Fprintf(w,
		`<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet"><title>Вход</title></head><body class="bg-light"><div class="container py-5"><div class="row justify-content-center"><div class="col-md-4"><div class="card shadow-sm"><div class="card-body"><h4 class="mb-3 text-center">Вход</h4>%s<form method="post" action="/login"><div class="mb-3"><label>Логин</label><input type="text" name="username" class="form-control" required></div><div class="mb-3"><label>Пароль</label><input type="password" name="password" class="form-control" required></div><button class="btn btn-primary w-100">Войти</button></form></div></div></div></div></div></body></html>`,
		errH)
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("session_id")
	if c != nil {
		a.deleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:   "session_id",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func authenticateUser(ctx context.Context, u, p string) (*User, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var usr User
	err := db.QueryRow(ctx,
		`SELECT id, username, password_hash, role, point_of_sale_id FROM users WHERE username=$1`, u).
		Scan(&usr.ID, &usr.Username, &usr.PasswordHash, &usr.Role, &usr.PointOfSaleID)
	if err != nil {
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(usr.PasswordHash), []byte(p)); err != nil {
		return nil, err
	}
	return &usr, nil
}

func (a *App) createSession(u *User) (string, *Session) {
	b := make([]byte, 32)
	rand.Read(b)
	sid := base64.URLEncoding.EncodeToString(b)
	sess := &Session{
		UserID:        u.ID,
		Username:      u.Username,
		Role:          u.Role,
		PointOfSaleID: u.PointOfSaleID,
		ExpiresAt:     time.Now().Add(8 * time.Hour),
	}
	a.mu.Lock()
	a.sessions[sid] = sess
	a.mu.Unlock()
	return sid, sess
}

func (a *App) getSessionFromRequest(r *http.Request) *Session {
	c, _ := r.Cookie("session_id")
	if c == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sessions[c.Value]
}

func (a *App) deleteSession(sid string) {
	a.mu.Lock()
	delete(a.sessions, sid)
	a.mu.Unlock()
}

func searchClient(ctx context.Context, code, phone string) (*Client, error) {
	var c Client
	q := `SELECT id, card_code, full_name, phone_number, current_points, discount_mode, fixed_rate FROM clients WHERE `
	if code != "" {
		q += `card_code=$1`
	} else {
		q += `phone_number=$1`
		code = phone
	}
	err := db.QueryRow(ctx, q, code).
		Scan(&c.ID, &c.CardCode, &c.FullName, &c.Phone, &c.CurrentPoints, &c.DiscountMode, &c.FixedRate)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return nil, nil
		}
		return nil, err
	}
	return &c, nil
}

func getClientByID(ctx context.Context, id int64) (*Client, error) {
	var c Client
	err := db.QueryRow(ctx,
		`SELECT id, card_code, full_name, phone_number, current_points, discount_mode, fixed_rate FROM clients WHERE id=$1`, id).
		Scan(&c.ID, &c.CardCode, &c.FullName, &c.Phone, &c.CurrentPoints, &c.DiscountMode, &c.FixedRate)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return nil, nil
		}
		return nil, err
	}
	return &c, nil
}

func getClientHistory(ctx context.Context, id int64, limit int) ([]Transaction, error) {
	rows, err := db.Query(ctx,
		`SELECT t.created_at, t.type, t.points_amount, COALESCE(t.kg_amount, 0), u.username
         FROM transactions t
         JOIN users u ON t.user_id=u.id
         WHERE t.client_id=$1
         ORDER BY t.created_at DESC
         LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []Transaction
	for rows.Next() {
		var t Transaction
		rows.Scan(&t.CreatedAt, &t.Type, &t.PointsAmount, &t.KgAmount, &t.Username)
		res = append(res, t)
	}
	return res, nil
}

func calculatePointsFromKg(kg int, client *Client) int {
	if client.DiscountMode == "fixed" {
		return kg * client.FixedRate
	}
	// Стандартная градация:
	// < 25 кг  -> 0
	// 25–124   -> 0.5 балла за кг (1 балл за 2 кг)
	// 125–499  -> 1 балл за кг
	// 500–999  -> 2 балла за кг
	// >= 1000  -> 3 балла за кг
	if kg < 25 {
		return 0
	}
	if kg < 125 {
		return kg / 2
	}
	if kg < 500 {
		return kg
	}
	if kg < 1000 {
		return kg * 2
	}
	return kg * 3
}

func applyPointsChange(ctx context.Context, cid int64, s *Session, typ string, pts, kg int, ip, ua string) (int, error) {
	tx, _ := db.Begin(ctx)
	defer tx.Rollback(ctx)
	var cur int
	if err := tx.QueryRow(ctx, `SELECT current_points FROM clients WHERE id=$1 FOR UPDATE`, cid).Scan(&cur); err != nil {
		return 0, err
	}
	newP := cur + pts
	if newP < 0 {
		return cur, fmt.Errorf("err")
	}
	var kgV interface{}
	if kg > 0 {
		kgV = kg
	}
	tx.Exec(ctx, `INSERT INTO transactions (client_id, user_id, point_of_sale_id, type, points_amount, kg_amount) VALUES ($1, $2, $3, $4, $5, $6)`, cid, s.UserID, s.PointOfSaleID, typ, pts, kgV)
	tx.Exec(ctx, `UPDATE clients SET current_points=$1 WHERE id=$2`, newP, cid)
	tx.Exec(ctx, `INSERT INTO audit_log (user_id, point_of_sale_id, table_name, record_id, action, field_name, old_value, new_value, ip_address, user_agent) VALUES ($1, $2, 'clients', $3, 'update', 'points', $4, $5, $6, $7)`, s.UserID, s.PointOfSaleID, cid, strconv.Itoa(cur), strconv.Itoa(newP), ip, ua)
	return newP, tx.Commit(ctx)
}

// Удаление операции (транзакции) и пересчёт баланса клиента
func deleteTransaction(ctx context.Context, txID int64, sess *Session, ip, ua string) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var clientID int64
	var points int
	// Берём нужную транзакцию
	err = tx.QueryRow(ctx, `SELECT client_id, points_amount FROM transactions WHERE id=$1 FOR UPDATE`, txID).Scan(&clientID, &points)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return fmt.Errorf("transaction not found")
		}
		return err
	}

	// Текущий баланс клиента
	var cur int
	if err := tx.QueryRow(ctx, `SELECT current_points FROM clients WHERE id=$1 FOR UPDATE`, clientID).Scan(&cur); err != nil {
		return err
	}

	// Отменяем эффект операции: если было +10, вычитаем 10; если было -5, прибавляем 5
	newP := cur - points
	if newP < 0 {
		newP = 0
	}

	if _, err := tx.Exec(ctx, `UPDATE clients SET current_points=$1 WHERE id=$2`, newP, clientID); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM transactions WHERE id=$1`, txID); err != nil {
		return err
	}

	// Логируем изменение баланса
	_, err = tx.Exec(ctx, `
        INSERT INTO audit_log (user_id, point_of_sale_id, table_name, record_id,
                               action, field_name, old_value, new_value, ip_address, user_agent)
        VALUES ($1, $2, 'clients', $3, 'update', 'points', $4, $5, $6, $7)
    `, sess.UserID, sess.PointOfSaleID, clientID,
		strconv.Itoa(cur), strconv.Itoa(newP), ip, ua)
	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func updateClientData(ctx context.Context, cid int64, s *Session, f, c, p, ip, ua string) (*Client, error) {
	tx, _ := db.Begin(ctx)
	defer tx.Rollback(ctx)
	var old Client
	if err := tx.QueryRow(ctx, `SELECT full_name, card_code, phone_number FROM clients WHERE id=$1 FOR UPDATE`, cid).Scan(&old.FullName, &old.CardCode, &old.Phone); err != nil {
		return nil, err
	}

	_, err := tx.Exec(ctx, `UPDATE clients SET full_name=$1, card_code=$2, phone_number=$3 WHERE id=$4`, f, c, p, cid)
	if err != nil {
		return nil, err
	}

	if old.FullName != f {
		tx.Exec(ctx, `INSERT INTO audit_log (user_id, point_of_sale_id, table_name, record_id, action, field_name, old_value, new_value, ip_address, user_agent) VALUES ($1, $2, 'clients', $3, 'update', 'full_name', $4, $5, $6, $7)`, s.UserID, s.PointOfSaleID, cid, old.FullName, f, ip, ua)
	}
	if old.CardCode != c {
		tx.Exec(ctx, `INSERT INTO audit_log (user_id, point_of_sale_id, table_name, record_id, action, field_name, old_value, new_value, ip_address, user_agent) VALUES ($1, $2, 'clients', $3, 'update', 'card_code', $4, $5, $6, $7)`, s.UserID, s.PointOfSaleID, cid, old.CardCode, c, ip, ua)
	}
	if old.Phone != p {
		tx.Exec(ctx, `INSERT INTO audit_log (user_id, point_of_sale_id, table_name, record_id, action, field_name, old_value, new_value, ip_address, user_agent) VALUES ($1, $2, 'clients', $3, 'update', 'phone_number', $4, $5, $6, $7)`, s.UserID, s.PointOfSaleID, cid, old.Phone, p, ip, ua)
	}

	return nil, tx.Commit(ctx)
}

func updateClientDiscount(ctx context.Context, clientID int64, mode string, rate int) error {
	_, err := db.Exec(ctx,
		`UPDATE clients SET discount_mode=$1, fixed_rate=$2 WHERE id=$3`,
		mode, rate, clientID)
	return err
}

func goldenStyle(mode string) string {
	if mode == "fixed" {
		return "background: linear-gradient(135deg, #f6d365 0%, #fda085 100%);"
	}
	return ""
}

func htmlEscape(s string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
	).Replace(s)
}
