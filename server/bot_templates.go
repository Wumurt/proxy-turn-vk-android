package main

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/device"
)

// ==================== Шаблоны ключей и выпуск пачкой ====================

// KeyTemplate — заготовка параметров ключа: /template задаёт её один раз,
// /batch по ней выпускает сразу N ключей.
type KeyTemplate struct {
	Days       int    `json:"days"`
	MaxDevices int    `json:"max_devices"`
	Ports      string `json:"ports"` // "dtls,wg,tun"
	// VkHash пуст — заглушка: в ссылке hashes= пустой, и клиент берёт хеши
	// из своих настроек.
	VkHash string `json:"vk_hash,omitempty"`
}

const (
	maxKeyTemplates = 20
	// maxTemplateNameLen в символах. Имя уходит в callback_data кнопки
	// удаления, а Telegram ограничивает её 64 байтами: 20 кириллических
	// символов — 40 байт плюс префикс.
	maxTemplateNameLen = 20

	templateUsage = "Формат: `/template <имя> <дни> [устройства] [порты] [хеш]`\n" +
		"• порты — `std` или `-` для стандартных, иначе `DTLS,WG,TUN`\n" +
		"• хеш — VK хеш (можно несколько через запятую) или `-` для заглушки\n\n" +
		"_Пример:_ `/template year 365 5` — год, до 5 устройств, стандартные порты, заглушка вместо хеша"
	batchUsage = "Формат: `/batch <шаблон> <количество>`\n_Пример:_ `/batch year 10`"
)

// parseTemplateName проверяет имя шаблона и приводит его к нижнему регистру.
// Разрешены только буквы, цифры и дефис: имя попадает в Markdown-разметку
// сообщений, где `_`, `*` и обратная кавычка ломают форматирование.
func parseTemplateName(raw string) (string, error) {
	if raw == "" || utf8.RuneCountInString(raw) > maxTemplateNameLen {
		return "", fmt.Errorf("имя шаблона — от 1 до %d символов", maxTemplateNameLen)
	}
	for _, r := range raw {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
			return "", errors.New("в имени шаблона допустимы только буквы, цифры и дефис")
		}
	}
	return strings.ToLower(raw), nil
}

func parseTemplatePorts(raw string) (string, error) {
	if raw == "std" || raw == "-" {
		return defaultKeyPorts, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return "", errors.New("порты — `std` или три числа через запятую без пробелов: `DTLS,WG,TUN`")
	}
	for _, part := range parts {
		port, err := strconv.Atoi(part)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("неверный порт %q", part)
		}
	}
	return raw, nil
}

// parseTemplateHash разбирает хеш так же, как ввод хеша в /new, но `-`
// означает заглушку.
func parseTemplateHash(raw string) (string, error) {
	hash := strings.ReplaceAll(raw, " ", "")
	if hash == "-" {
		return "", nil
	}
	if strings.Contains(hash, "http") || strings.Contains(hash, "/") {
		return "", errors.New("нужен только хеш, ссылки не поддерживаются")
	}
	return hash, nil
}

// parseTemplateCommand разбирает аргументы
// `/template <имя> <дни> [устройства] [порты] [хеш]`.
// По умолчанию: 1 устройство, стандартные порты, заглушка вместо хеша.
func parseTemplateCommand(args []string) (string, *KeyTemplate, error) {
	if len(args) < 2 {
		return "", nil, errors.New("укажите имя шаблона и срок в днях")
	}
	name, err := parseTemplateName(args[0])
	if err != nil {
		return "", nil, err
	}
	tpl := &KeyTemplate{MaxDevices: 1, Ports: defaultKeyPorts}

	tpl.Days, err = strconv.Atoi(args[1])
	if err != nil || tpl.Days < 1 || tpl.Days > 365 {
		return "", nil, errors.New("срок — число дней от 1 до 365")
	}
	if len(args) > 2 {
		tpl.MaxDevices, err = strconv.Atoi(args[2])
		if err != nil || tpl.MaxDevices < 1 {
			return "", nil, errors.New("лимит устройств — целое число от 1")
		}
	}
	if len(args) > 3 {
		if tpl.Ports, err = parseTemplatePorts(args[3]); err != nil {
			return "", nil, err
		}
	}
	if len(args) > 4 {
		// Хеши через запятую могут прийти с пробелами после запятых и
		// разъехаться на несколько аргументов — склеиваем хвост обратно.
		if tpl.VkHash, err = parseTemplateHash(strings.Join(args[4:], "")); err != nil {
			return "", nil, err
		}
	}
	return name, tpl, nil
}

// parseBatchCommand разбирает аргументы `/batch <шаблон> <количество>`.
func parseBatchCommand(args []string) (string, int, error) {
	if len(args) != 2 {
		return "", 0, errors.New("укажите шаблон и количество ключей")
	}
	name, err := parseTemplateName(args[0])
	if err != nil {
		return "", 0, err
	}
	count, err := strconv.Atoi(args[1])
	if err != nil || count < 1 || count > maxGeneratedPasswords {
		return "", 0, fmt.Errorf("количество — число от 1 до %d", maxGeneratedPasswords)
	}
	return name, count, nil
}

// botErrorText оформляет ошибку разбора команды как ответ бота: с заглавной
// буквы, как остальные его сообщения.
func botErrorText(err error) string {
	text := err.Error()
	r, size := utf8.DecodeRuneInString(text)
	return "❌ " + string(unicode.ToUpper(r)) + text[size:]
}

// issuedKey — выпущенный ключ в том виде, в каком он уходит админу.
type issuedKey struct {
	Password string
	Label    string
}

// createBatchLocked выпускает count ключей по шаблону. Всё или ничего: если
// мест не хватает, не создаётся ни одного, а сбой посередине откатывает уже
// выпущенные — иначе в базе остались бы ключи, о которых админ не узнает из
// ответа бота. Базу не сохраняет. Вызывать под dbMutex.
func createBatchLocked(tpl *KeyTemplate, count int) ([]issuedKey, error) {
	if count > freePasswordSlotsLocked() {
		return nil, errPasswordLimit
	}
	keys := make([]issuedKey, 0, count)
	for i := 0; i < count; i++ {
		pass, entry, err := createPasswordLocked(tpl.Days, tpl.MaxDevices, tpl.Ports, tpl.VkHash, "")
		if err != nil {
			for _, key := range keys {
				delete(db.Passwords, key.Password)
				serverWrapKeys.RemovePassword(key.Password)
			}
			return nil, err
		}
		keys = append(keys, issuedKey{Password: pass, Label: entry.Label})
	}
	return keys, nil
}

func describeTemplatePorts(tpl *KeyTemplate) string {
	if tpl.Ports == defaultKeyPorts {
		return "стандартные порты"
	}
	return "порты " + tpl.Ports
}

func describeTemplateHash(tpl *KeyTemplate) string {
	if tpl.VkHash == "" {
		return "хеш: заглушка"
	}
	return fmt.Sprintf("хеш: `%s`", tpl.VkHash)
}

// describeTemplate — однострочное описание шаблона для сообщений бота.
func describeTemplate(tpl *KeyTemplate) string {
	return fmt.Sprintf("%d дн., до %d устр., %s, %s",
		tpl.Days, tpl.MaxDevices, describeTemplatePorts(tpl), describeTemplateHash(tpl))
}

// renderBatchFile — текстовый файл с выпущенной пачкой: по блоку на ключ,
// чтобы каждый можно было скопировать и отдать отдельному человеку.
func renderBatchFile(name string, tpl *KeyTemplate, peer string, keys []issuedKey, now time.Time) []byte {
	expires := now.Add(time.Duration(tpl.Days) * 24 * time.Hour)
	hash := "заглушка — клиент подставит хеши из своих настроек"
	if tpl.VkHash != "" {
		hash = tpl.VkHash
	}

	var b strings.Builder
	fmt.Fprintf(&b, "qWDTT — ключи по шаблону «%s», выпущены %s\n", name, now.Format("02.01.2006 15:04"))
	fmt.Fprintf(&b, "Срок: %d дн. (до %s), устройств на ключ: до %d\n", tpl.Days, expires.Format("02.01.2006"), tpl.MaxDevices)
	fmt.Fprintf(&b, "VK хеш: %s\n\n", hash)
	for i, key := range keys {
		fmt.Fprintf(&b, "%d. %s\n", i+1, key.Label)
		fmt.Fprintf(&b, "   пароль: %s\n", key.Password)
		fmt.Fprintf(&b, "   %s\n", qwdttConfigLink(key.Label, peer, tpl.VkHash, key.Password))
		// Legacy-клиент своих хешей не подставляет: без хеша ссылка ему бесполезна.
		if tpl.VkHash != "" {
			fmt.Fprintf(&b, "   %s\n", legacyWdttLink(peer, tpl.Ports, key.Password, tpl.VkHash))
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// sortedTemplateNamesLocked — имена шаблонов в стабильном порядке для списка
// и кнопок. Вызывать под dbMutex.
func sortedTemplateNamesLocked() []string {
	names := make([]string, 0, len(db.Templates))
	for name := range db.Templates {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sendTemplateList(token string, adminID int64) {
	dbMutex.Lock()
	names := sortedTemplateNamesLocked()
	txt := "📋 *Шаблоны ключей:*\n\n"
	var keyboard [][]map[string]interface{}
	if len(names) == 0 {
		txt += "_Шаблонов пока нет._\n"
	}
	for _, name := range names {
		txt += fmt.Sprintf("*%s* — %s\n", name, describeTemplate(db.Templates[name]))
		keyboard = append(keyboard, []map[string]interface{}{
			{"text": "🗑 Удалить «" + name + "»", "callback_data": "tpldel_" + name},
		})
	}
	dbMutex.Unlock()

	txt += "\nСоздать ключи: `/batch <шаблон> <количество>`\n\n" + templateUsage
	var markup interface{}
	if len(keyboard) > 0 {
		markup = map[string]interface{}{"inline_keyboard": keyboard}
	}
	sendTelegram(token, adminID, txt, markup)
}

// handleTemplateCommand сохраняет шаблон; шаблон с тем же именем заменяется.
func handleTemplateCommand(token string, adminID int64, args []string) {
	name, tpl, err := parseTemplateCommand(args)
	if err != nil {
		sendTelegram(token, adminID, botErrorText(err)+"\n\n"+templateUsage, nil)
		return
	}

	dbMutex.Lock()
	if db.Templates == nil {
		db.Templates = make(map[string]*KeyTemplate)
	}
	_, replacing := db.Templates[name]
	if !replacing && len(db.Templates) >= maxKeyTemplates {
		dbMutex.Unlock()
		sendTelegram(token, adminID, fmt.Sprintf("❌ Шаблонов уже %d — это максимум. Удалите ненужный через /templates.", maxKeyTemplates), nil)
		return
	}
	db.Templates[name] = tpl
	saveErr := saveDB()
	dbMutex.Unlock()

	if saveErr != nil {
		sendTelegram(token, adminID, "⚠️ Шаблон действует, но не сохранился на диск и пропадёт после перезапуска сервера.", nil)
	}
	verb := "сохранён"
	if replacing {
		verb = "обновлён"
	}
	sendTelegram(token, adminID, fmt.Sprintf("✅ Шаблон *%s* %s: %s\n\nСоздать ключи: `/batch %s 10`",
		name, verb, describeTemplate(tpl), name), nil)
}

func handleTemplateDelete(token string, adminID int64, name string) {
	dbMutex.Lock()
	_, exists := db.Templates[name]
	if exists {
		delete(db.Templates, name)
		saveDB()
	}
	dbMutex.Unlock()

	if !exists {
		sendTelegram(token, adminID, "❌ Такого шаблона уже нет.", nil)
		return
	}
	sendTelegram(token, adminID, fmt.Sprintf("🗑 Шаблон *%s* удалён. Выпущенные по нему ключи остаются.", name), nil)
}

// handleBatchCommand выпускает пачку ключей по шаблону и присылает их одним
// файлом: N отдельных сообщений упёрлись бы в ограничение Telegram на частоту
// отправки и утопили бы чат.
func handleBatchCommand(token string, adminID int64, wgDev *device.Device, args []string) {
	name, count, err := parseBatchCommand(args)
	if err != nil {
		sendTelegram(token, adminID, botErrorText(err)+"\n\n"+batchUsage, nil)
		return
	}

	dbMutex.Lock()
	tpl := db.Templates[name]
	if tpl == nil {
		dbMutex.Unlock()
		sendTelegram(token, adminID, fmt.Sprintf("❌ Шаблона *%s* нет. Список шаблонов: /templates", name), nil)
		return
	}
	tplCopy := *tpl
	if cleanupExpiredPasswordsLocked(wgDev) > 0 {
		saveDB()
	}
	if free := freePasswordSlotsLocked(); count > free {
		dbMutex.Unlock()
		sendTelegram(token, adminID, fmt.Sprintf("❌ Свободно мест: %d из %d, а запрошено %d. Уменьшите количество или удалите ненужные доступы через /list.",
			free, maxGeneratedPasswords, count), nil)
		return
	}
	keys, err := createBatchLocked(&tplCopy, count)
	if err != nil {
		dbMutex.Unlock()
		sendTelegram(token, adminID, "❌ Не удалось выпустить ключи, ни один не создан. Повторите /batch.", nil)
		return
	}
	saveErr := saveDB()
	dbMutex.Unlock()

	now := time.Now()
	expires := now.Add(time.Duration(tplCopy.Days) * 24 * time.Hour)
	txt := fmt.Sprintf("✅ Создано ключей: %d по шаблону *%s*\n\n⏰ Действуют %d дн. (до %s)\n📱 До %d устройств на ключ\n🔑 VK %s\n\nСсылки — в файле ниже, все ключи есть в /list.",
		len(keys), name, tplCopy.Days, expires.Format("02.01.2006"), tplCopy.MaxDevices, describeTemplateHash(&tplCopy))
	if tplCopy.VkHash == "" {
		txt += "\n\n_Хеш в ключах не задан — клиент возьмёт хеши из своих настроек._"
	}
	if saveErr != nil {
		txt += "\n\n⚠️ Ключи работают, но не сохранились на диск и пропадут после перезапуска сервера."
	}
	sendTelegram(token, adminID, txt, nil)

	fileName := fmt.Sprintf("qwdtt_%s_%s.txt", name, now.Format("2006-01-02_15-04"))
	sendTelegramFile(token, adminID, fileName, renderBatchFile(name, &tplCopy, getPublicIP(), keys, now))
}
