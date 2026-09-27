package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// withTestDB подменяет глобальную базу и хранилище WRAP-ключей на пустые и
// возвращает их обратно после теста: создание ключей пишет в оба.
func withTestDB(t *testing.T) {
	t.Helper()
	prevDB, prevKeys := db, serverWrapKeys
	db = &Database{
		Passwords: map[string]*PasswordEntry{},
		Devices:   map[string]*ClientDevice{},
	}
	serverWrapKeys = newWrapKeyStore()
	t.Cleanup(func() { db, serverWrapKeys = prevDB, prevKeys })
}

func TestParseTemplateCommand(t *testing.T) {
	cases := []struct {
		args    string
		name    string
		days    int
		devices int
		ports   string
		hash    string
	}{
		// Пример из запроса: год, 5 устройств, стандартные порты, заглушка.
		{"year 365 5", "year", 365, 5, defaultKeyPorts, ""},
		{"year 365 5 std -", "year", 365, 5, defaultKeyPorts, ""},
		{"Year 365 5 - -", "year", 365, 5, defaultKeyPorts, ""},
		{"month 30", "month", 30, 1, defaultKeyPorts, ""},
		{"год 365 2", "год", 365, 2, defaultKeyPorts, ""},
		{"custom 30 3 56010,56011,9001 abc", "custom", 30, 3, "56010,56011,9001", "abc"},
		// Несколько хешей через запятую, в том числе с пробелами после запятой.
		{"multi 7 1 std abc, def", "multi", 7, 1, defaultKeyPorts, "abc,def"},
	}
	for _, c := range cases {
		name, tpl, err := parseTemplateCommand(strings.Fields(c.args))
		if err != nil {
			t.Errorf("%q: неожиданная ошибка: %v", c.args, err)
			continue
		}
		if name != c.name || tpl.Days != c.days || tpl.MaxDevices != c.devices ||
			tpl.Ports != c.ports || tpl.VkHash != c.hash {
			t.Errorf("%q: получили (%q, %+v), ожидали имя %q, %d дн., %d устр., порты %q, хеш %q",
				c.args, name, *tpl, c.name, c.days, c.devices, c.ports, c.hash)
		}
	}
}

func TestParseTemplateCommandRejectsBadInput(t *testing.T) {
	for _, args := range []string{
		"",
		"year",
		"year 0",
		"year 366",
		"year abc",
		"year 30 0",
		"year 30 -1",
		"year 30 x",
		"year 30 1 56000,56001",
		"year 30 1 56000,56001,70000",
		"year 30 1 56000,56001,0",
		"year 30 1 a,b,c",
		"year 30 1 std https://vk.com/call/join/abc",
		"year 30 1 std abc/def",
		// Имя уходит в callback_data и в Markdown-разметку: только буквы,
		// цифры и дефис, не длиннее лимита.
		"a_b 30",
		"a*b 30",
		"`x` 30",
		strings.Repeat("я", maxTemplateNameLen+1) + " 30",
	} {
		if _, _, err := parseTemplateCommand(strings.Fields(args)); err == nil {
			t.Errorf("%q: ожидалась ошибка", args)
		}
	}
}

func TestParseBatchCommand(t *testing.T) {
	name, count, err := parseBatchCommand(strings.Fields("Year 10"))
	if err != nil || name != "year" || count != 10 {
		t.Fatalf("получили (%q, %d, %v), ожидали (year, 10, nil)", name, count, err)
	}
	for _, args := range []string{"", "year", "year 0", "year -3", "year x", "year 10 20",
		fmt.Sprintf("year %d", maxGeneratedPasswords+1)} {
		if _, _, err := parseBatchCommand(strings.Fields(args)); err == nil {
			t.Errorf("%q: ожидалась ошибка", args)
		}
	}
}

func TestCreateBatchLockedIssuesKeysFromTemplate(t *testing.T) {
	withTestDB(t)
	db.Passwords["existing"] = &PasswordEntry{Label: "Доступ 1"}

	tpl := &KeyTemplate{Days: 365, MaxDevices: 5, Ports: defaultKeyPorts}
	before := time.Now()
	keys, err := createBatchLocked(tpl, 10)
	if err != nil {
		t.Fatalf("createBatchLocked: %v", err)
	}
	if len(keys) != 10 || len(db.Passwords) != 11 {
		t.Fatalf("выпущено %d ключей, в базе %d записей; ожидали 10 и 11", len(keys), len(db.Passwords))
	}
	if got := serverWrapKeys.Count(); got != 10 {
		t.Fatalf("WRAP-ключей %d, ожидали 10: без них сервер не примет ни один новый ключ", got)
	}

	labels := map[string]bool{"Доступ 1": true}
	for _, key := range keys {
		entry := db.Passwords[key.Password]
		if entry == nil {
			t.Fatalf("ключ %q не попал в базу", key.Password)
		}
		if entry.MaxDevices != 5 || entry.Ports != defaultKeyPorts || entry.VkHash != "" {
			t.Errorf("ключ %q создан не по шаблону: %+v", key.Password, *entry)
		}
		wantExpiry := before.Add(365 * 24 * time.Hour).Unix()
		if entry.ExpiresAt < wantExpiry || entry.ExpiresAt > wantExpiry+60 {
			t.Errorf("ключ %q: expires_at %d, ожидали около %d", key.Password, entry.ExpiresAt, wantExpiry)
		}
		if key.Label != entry.Label {
			t.Errorf("ключ %q: в выдаче имя %q, в базе %q", key.Password, key.Label, entry.Label)
		}
		if labels[entry.Label] {
			t.Errorf("имя %q выдано дважды", entry.Label)
		}
		labels[entry.Label] = true
	}
}

// Всё или ничего: если мест под пакет не хватает, админ не должен получить
// половину ключей, о которых не узнает из ответа бота.
func TestCreateBatchLockedRefusesWhenNotEnoughSlots(t *testing.T) {
	withTestDB(t)
	for i := 0; i < maxGeneratedPasswords-5; i++ {
		db.Passwords[fmt.Sprintf("pass%03d", i)] = &PasswordEntry{}
	}

	if free := freePasswordSlotsLocked(); free != 5 {
		t.Fatalf("свободно %d мест, ожидали 5", free)
	}
	_, err := createBatchLocked(&KeyTemplate{Days: 30, MaxDevices: 1, Ports: defaultKeyPorts}, 6)
	if err == nil {
		t.Fatal("ожидалась ошибка: запрошено 6 ключей при 5 свободных местах")
	}
	if len(db.Passwords) != maxGeneratedPasswords-5 || serverWrapKeys.Count() != 0 {
		t.Fatalf("после отказа в базе %d записей и %d WRAP-ключей — пакет создан частично",
			len(db.Passwords), serverWrapKeys.Count())
	}

	keys, err := createBatchLocked(&KeyTemplate{Days: 30, MaxDevices: 1, Ports: defaultKeyPorts}, 5)
	if err != nil || len(keys) != 5 || freePasswordSlotsLocked() != 0 {
		t.Fatalf("ровно 5 ключей на 5 мест: получили %d ключей, ошибка %v", len(keys), err)
	}
}

// Раньше имя бралось как «Доступ <число записей + 1>» и после удаления
// доступа совпадало с уже существующим. При выпуске пачкой повторы
// становятся нормой, и в файле со ссылками их не различить.
func TestNextPasswordLabelSkipsTakenLabels(t *testing.T) {
	withTestDB(t)
	db.Passwords["a"] = &PasswordEntry{Label: "Доступ 1"}
	db.Passwords["c"] = &PasswordEntry{Label: "Доступ 3"}

	if got := nextPasswordLabel(); got != "Доступ 4" {
		t.Fatalf("получили %q, ожидали «Доступ 4»: «Доступ 3» уже занят", got)
	}
}

func TestQwdttConfigLinkWithPlaceholderHash(t *testing.T) {
	link := qwdttConfigLink("Доступ 1", "203.0.113.5", "", "Pa55&word")
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("ссылка не разбирается: %v", err)
	}
	q := u.Query()
	// Пустой hashes клиент понимает как «брать хеши из своих настроек».
	if !q.Has("hashes") || q.Get("hashes") != "" {
		t.Fatalf("hashes должен присутствовать и быть пустым: %q", link)
	}
	if q.Get("name") != "Доступ 1" || q.Get("peer") != "203.0.113.5" || q.Get("pass") != "Pa55&word" {
		t.Fatalf("поля ссылки искажены: %q", link)
	}
}

func TestLegacyWdttLink(t *testing.T) {
	if got := legacyWdttLink("1.2.3.4", "", "pw", "h"); got != "wdtt://1.2.3.4:56000:56001:9000:pw:h" {
		t.Fatalf("порты по умолчанию: %q", got)
	}
	if got := legacyWdttLink("1.2.3.4", "1,2,3", "pw", "h"); got != "wdtt://1.2.3.4:1:2:3:pw:h" {
		t.Fatalf("свои порты: %q", got)
	}
	// Испорченная строка портов в базе не должна ронять бота паникой.
	if got := legacyWdttLink("1.2.3.4", "1,2", "pw", "h"); got != "wdtt://1.2.3.4:56000:56001:9000:pw:h" {
		t.Fatalf("битые порты: %q", got)
	}
}

func TestRenderBatchFile(t *testing.T) {
	keys := []issuedKey{{Password: "AAAA1111", Label: "Доступ 2"}, {Password: "BBBB2222", Label: "Доступ 3"}}
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.Local)

	placeholder := string(renderBatchFile("year", &KeyTemplate{Days: 365, MaxDevices: 5, Ports: defaultKeyPorts}, "203.0.113.5", keys, now))
	for _, key := range keys {
		if !strings.Contains(placeholder, key.Password) || !strings.Contains(placeholder, key.Label) {
			t.Fatalf("в файле нет ключа %+v:\n%s", key, placeholder)
		}
		link := qwdttConfigLink(key.Label, "203.0.113.5", "", key.Password)
		if !strings.Contains(placeholder, link) {
			t.Fatalf("в файле нет ссылки %q:\n%s", link, placeholder)
		}
	}
	if !strings.Contains(placeholder, "27.09.2027") {
		t.Fatalf("в файле нет даты окончания:\n%s", placeholder)
	}
	// Legacy-ссылка без хеша бессмысленна: старый клиент своих хешей не подставит.
	if strings.Contains(placeholder, " wdtt://") {
		t.Fatalf("legacy-ссылка при заглушке вместо хеша:\n%s", placeholder)
	}

	withHash := string(renderBatchFile("month", &KeyTemplate{Days: 30, MaxDevices: 1, Ports: "1,2,3", VkHash: "h1"}, "203.0.113.5", keys, now))
	if !strings.Contains(withHash, legacyWdttLink("203.0.113.5", "1,2,3", "AAAA1111", "h1")) {
		t.Fatalf("нет legacy-ссылки при заданном хеше:\n%s", withHash)
	}
}

// Шаблоны живут в passwords.json рядом с доступами: переустановка сервера
// сохраняет этот файл, значит, и шаблоны.
func TestTemplatesSurviveDatabaseRoundTrip(t *testing.T) {
	in := &Database{
		Passwords: map[string]*PasswordEntry{},
		Devices:   map[string]*ClientDevice{},
		Templates: map[string]*KeyTemplate{"year": {Days: 365, MaxDevices: 5, Ports: defaultKeyPorts}},
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Database
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	got := out.Templates["year"]
	if got == nil || *got != *in.Templates["year"] {
		t.Fatalf("шаблон потерялся при сохранении: %s", data)
	}
}
