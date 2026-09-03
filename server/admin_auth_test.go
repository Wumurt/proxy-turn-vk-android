// SPDX-License-Identifier: MIT
// admin_auth_test.go — авторизация admin API.
//
// Цена ошибки здесь отличается от остального непокрытого кода: не сломанная
// связность, а посторонний с правами администратора на чужом VPS. Транспорт
// (TLS + пиннинг на клиенте) в порядке, проверяется решение о доступе.

package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Состояние авторизации живёт в пакетных переменных, поэтому каждый тест
// начинает с чистого листа и прибирает за собой.
func resetAdminAuth(t *testing.T) {
	t.Helper()
	clear := func() {
		adminAuthMu.Lock()
		adminAuthAttempts = map[string]adminAuthAttempt{}
		adminAuthMu.Unlock()
		setAdminAPIToken("")
	}
	clear()
	t.Cleanup(clear)
}

func adminRequest(remoteAddr, authHeader string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/admin/passwords", nil)
	r.RemoteAddr = remoteAddr
	if authHeader != "" {
		r.Header.Set("Authorization", authHeader)
	}
	return r
}

// ─── Сверка токена ───

func TestAdminAuthAcceptsTheConfiguredToken(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	if !adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer s3cret-token")) {
		t.Fatal("верный токен отвергнут")
	}
}

func TestAdminAuthRejectsWrongToken(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	for _, token := range []string{
		"s3cret-toke",   // на символ короче
		"s3cret-tokenX", // на символ длиннее
		"S3CRET-TOKEN",  // другой регистр
		"",
	} {
		if adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer "+token)) {
			t.Fatalf("принят неверный токен %q", token)
		}
	}
}

/*
Сервер, запущенный без токена, не должен пускать никого. Хеш пустой строки —
совершенно обычное значение, и без флага готовности запрос с пустым Bearer
совпал бы с ним побайтово.
*/
func TestAdminAuthRefusesEveryoneWhenNoTokenConfigured(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("")

	for _, header := range []string{"Bearer ", "Bearer anything", "Bearer  "} {
		if adminAuthorized(adminRequest("203.0.113.10:5555", header)) {
			t.Fatalf("сервер без настроенного токена принял %q", header)
		}
	}
}

func TestAdminAuthRejectsMissingHeader(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	if adminAuthorized(adminRequest("203.0.113.10:5555", "")) {
		t.Fatal("принят запрос без заголовка Authorization")
	}
}

func TestAdminAuthRejectsOtherSchemes(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	for _, header := range []string{
		"Basic s3cret-token",
		"bearer s3cret-token", // схема сверяется с учётом регистра
		"BEARER s3cret-token",
		"Bearers3cret-token", // нет пробела после схемы
		"s3cret-token",       // вообще без схемы
	} {
		if adminAuthorized(adminRequest("203.0.113.10:5555", header)) {
			t.Fatalf("принят заголовок %q", header)
		}
	}
}

func TestAdminAuthTrimsWhitespaceAroundTheToken(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	if !adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer   s3cret-token  ")) {
		t.Fatal("токен с пробелами по краям отвергнут")
	}
}

// ─── Ограничение попыток ───

func failTimes(t *testing.T, remoteAddr string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if adminAuthorized(adminRequest(remoteAddr, "Bearer wrong")) {
			t.Fatalf("подбор %d принят", i)
		}
	}
}

func TestAdminAuthBlocksAfterFiveFailures(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "203.0.113.10:5555", 5)

	// Блокировка обязана перевесить верный токен, иначе подбор ничем не ограничен.
	if adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer s3cret-token")) {
		t.Fatal("после пяти промахов верный токен всё ещё пускает")
	}
}

func TestAdminAuthDoesNotBlockBeforeTheFifthFailure(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "203.0.113.10:5555", 4)

	if !adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer s3cret-token")) {
		t.Fatal("четыре промаха уже заблокировали доступ")
	}
}

// Счётчик привязан к адресу, а не к соединению: иначе подбор возобновлялся бы
// сменой исходящего порта.
func TestAdminAuthLimitIsSharedAcrossSourcePorts(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")

	for i := 0; i < 5; i++ {
		port := 40000 + i
		if adminAuthorized(adminRequest("203.0.113.10:"+strconv.Itoa(port), "Bearer wrong")) {
			t.Fatalf("подбор с порта %d принят", port)
		}
	}
	if adminAuthorized(adminRequest("203.0.113.10:59999", "Bearer s3cret-token")) {
		t.Fatal("смена исходящего порта обошла блокировку")
	}
}

func TestAdminAuthBlockAppliesPerHost(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "203.0.113.10:5555", 5)

	if !adminAuthorized(adminRequest("198.51.100.7:5555", "Bearer s3cret-token")) {
		t.Fatal("блокировка одного адреса задела другой")
	}
}

func TestAdminAuthSuccessClearsTheFailureCount(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "203.0.113.10:5555", 4)

	if !adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer s3cret-token")) {
		t.Fatal("верный токен отвергнут после четырёх промахов")
	}
	// Счётчик сброшен, поэтому следующие четыре промаха снова не блокируют.
	failTimes(t, "203.0.113.10:5555", 4)
	if !adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer s3cret-token")) {
		t.Fatal("успешный вход не сбросил счётчик промахов")
	}
}

func TestAdminAuthUsesRemoteAddrWithoutPortAsIs(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "unix-socket", 5)

	if adminAuthorized(adminRequest("unix-socket", "Bearer s3cret-token")) {
		t.Fatal("адрес без порта не попал под ограничение попыток")
	}
}

// ─── Машина состояний блокировки (время передаётся явно) ───

func attemptFor(t *testing.T, host string) adminAuthAttempt {
	t.Helper()
	adminAuthMu.Lock()
	defer adminAuthMu.Unlock()
	return adminAuthAttempts[host]
}

func TestFailuresSpreadWiderThanTheWindowDoNotAccumulate(t *testing.T) {
	resetAdminAuth(t)
	base := time.Now()

	// Окно — минута; промах раз в две минуты каждый раз начинает счёт заново.
	for i := 0; i < 10; i++ {
		recordAdminAuthFailure("203.0.113.10", base.Add(time.Duration(i)*2*time.Minute))
	}
	got := attemptFor(t, "203.0.113.10")
	if got.count != 1 {
		t.Fatalf("count = %d, ожидался 1: окно не сбрасывается", got.count)
	}
	if !got.blockedTill.IsZero() {
		t.Fatal("редкие промахи привели к блокировке")
	}
}

func TestFiveFailuresInsideTheWindowBlockForFiveMinutes(t *testing.T) {
	resetAdminAuth(t)
	base := time.Now()

	for i := 0; i < 5; i++ {
		recordAdminAuthFailure("203.0.113.10", base.Add(time.Duration(i)*time.Second))
	}
	got := attemptFor(t, "203.0.113.10")
	if got.count != 5 {
		t.Fatalf("count = %d, ожидался 5", got.count)
	}
	last := base.Add(4 * time.Second)
	if want := last.Add(5 * time.Minute); !got.blockedTill.Equal(want) {
		t.Fatalf("blockedTill = %v, ожидалось %v", got.blockedTill, want)
	}
}

func TestStaleEntriesAreCollected(t *testing.T) {
	resetAdminAuth(t)
	base := time.Now()

	recordAdminAuthFailure("198.51.100.7", base)
	// Спустя час запись первого адреса не нужна: и окно вышло, и блокировки нет.
	recordAdminAuthFailure("203.0.113.10", base.Add(time.Hour))

	adminAuthMu.Lock()
	_, stale := adminAuthAttempts["198.51.100.7"]
	_, fresh := adminAuthAttempts["203.0.113.10"]
	adminAuthMu.Unlock()
	if stale {
		t.Fatal("протухшая запись не вычищена: карта растёт от чужих адресов")
	}
	if !fresh {
		t.Fatal("свежая запись потеряна")
	}
}

// Блокировка не должна продлеваться сама собой: пока адрес заблокирован,
// adminAuthorized выходит раньше записи промаха, иначе стук в дверь держал бы
// блокировку вечно.
func TestBlockedHostIsNotBlockedFurtherByMoreAttempts(t *testing.T) {
	resetAdminAuth(t)
	setAdminAPIToken("s3cret-token")
	failTimes(t, "203.0.113.10:5555", 5)

	blockedTill := attemptFor(t, "203.0.113.10").blockedTill
	if blockedTill.IsZero() {
		t.Fatal("блокировка не выставлена")
	}
	for i := 0; i < 10; i++ {
		adminAuthorized(adminRequest("203.0.113.10:5555", "Bearer wrong"))
	}
	if got := attemptFor(t, "203.0.113.10").blockedTill; !got.Equal(blockedTill) {
		t.Fatalf("блокировка продлилась: было %v, стало %v", blockedTill, got)
	}
}
