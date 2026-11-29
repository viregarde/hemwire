// Пакет htpasswd реализует чтение и проверку файлов с учётными данными
// в формате htpasswd, который использует Apache.
//
// Поддерживаемые схемы хранения паролей:
//
//	bcrypt   $2y$ / $2a$ / $2b$  (htpasswd -B) - рекомендуется
//	APR1     $apr1$               (htpasswd -m)   - Apache MD5
//	SHA1     {SHA}                (htpasswd -s)
//	plain    без префикса         (htpasswd -p)   - небезопасно
//
// Устаревшая схема DES из crypt(3) (htpasswd -d, хэш из 13 символов)
// намеренно не поддерживается: она обрезает пароли до 8 символов и
// требует системной реализации crypt(3).
//
// Файлы разбираются в неизменяемый снимок, который можно передать на
// горячий путь без всяких блокировок.
package htpasswd

import (
	"bufio"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Scheme определяет схему хранения пароля в записи.
type Scheme int

const (
	// SchemeUnknown — нулевое значение, используется для записей,
	// которые не удалось разобрать.
	SchemeUnknown Scheme = iota
	// SchemeBcrypt — схема bcrypt ($2y$, $2a$, $2b$).
	SchemeBcrypt
	// SchemeAPR1 — схема Apache MD5 ($apr1$).
	SchemeAPR1
	// SchemeSHA1 — схема SHA-1 ({SHA}).
	SchemeSHA1
	// SchemePlain — схема открытого текста (без префикса).
	SchemePlain
)

// String реализует интерфейс fmt.Stringer.
func (s Scheme) String() string {
	switch s {
	case SchemeBcrypt:
		return "bcrypt"
	case SchemeAPR1:
		return "apr1"
	case SchemeSHA1:
		return "sha1"
	case SchemePlain:
		return "plain"
	default:
		return "unknown"
	}
}

// Insecure сообщает, не обеспечивает ли схема никакой реальной защиты.
func (s Scheme) Insecure() bool { return s == SchemePlain }

// Entry — одна сохранённая учётная запись.
type Entry struct {
	// Scheme — схема сохранённого хэша.
	Scheme Scheme
	// Hash — хэш в том виде, в каком он записан в файл.
	Hash string
}

// File — неизменяемый снимок одного или нескольких файлов htpasswd.
//
// File безопасен для одновременного использования.
type File struct {
	users map[string]Entry
	// Неподдерживаемая запись затеняет пароль из предыдущего файла.
	disabled map[string]bool
	// sources — список файлов, из которых собран снимок, в порядке
	// загрузки.
	sources []string
	// dummyHash используется, чтобы время поиска неизвестного
	// пользователя совпадало со временем поиска известного.
	dummyHash string
	// warnings — предупреждения, собранные при загрузке.
	warnings []string
}

// ErrUnknownUser возвращается функцией Verify, если пользователя нет.
var ErrUnknownUser = errors.New("htpasswd: unknown user")

// dummyPasswordHash — корректный хэш bcrypt, используемый для выравнивания
// времени проверки.
const dummyPasswordHash = "$2y$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"

// New возвращает пустой файл учётных данных.
func New() *File {
	return &File{
		users:     make(map[string]Entry),
		disabled:  make(map[string]bool),
		dummyHash: dummyPasswordHash,
	}
}

// Users возвращает количество пользователей в снимке.
func (f *File) Users() int {
	if f == nil {
		return 0
	}
	return len(f.users)
}

// Sources возвращает список файлов, из которых загружен снимок.
func (f *File) Sources() []string {
	if f == nil {
		return nil
	}
	return append([]string(nil), f.sources...)
}

// Warnings возвращает некритичные проблемы, обнаруженные при загрузке.
func (f *File) Warnings() []string {
	if f == nil {
		return nil
	}
	return append([]string(nil), f.warnings...)
}

// Has сообщает, есть ли данный пользователь в снимке.
func (f *File) Has(user string) bool {
	if f == nil {
		return false
	}
	_, ok := f.users[user]
	return ok
}

// Lookup возвращает сохранённую запись пользователя.
func (f *File) Lookup(user string) (Entry, bool) {
	if f == nil {
		return Entry{}, false
	}
	e, ok := f.users[user]
	return e, ok
}

// Verify сверяет пароль с сохранёнными учётными данными пользователя.
//
// Функция возвращает nil, если пароль подходит, и ошибку в противном
// случае. Для неизвестного пользователя возвращается ErrUnknownUser, но при
// этом всё равно выполняется фиктивное вычисление хэша, чтобы по времени
// ответа нельзя было узнать, существует ли пользователь.
func (f *File) Verify(user, password string) error {
	if f == nil {
		return ErrUnknownUser
	}
	entry, ok := f.users[user]
	if !ok {
		// Выравниваем время проверки отсутствующего пользователя
		// со временем проверки существующего.
		_ = bcrypt.CompareHashAndPassword([]byte(f.dummyHash), []byte(password))
		return ErrUnknownUser
	}
	return verifyEntry(entry, password)
}

func verifyEntry(entry Entry, password string) error {
	switch entry.Scheme {
	case SchemeBcrypt:
		if err := bcrypt.CompareHashAndPassword([]byte(entry.Hash), []byte(password)); err != nil {
			return fmt.Errorf("htpasswd: password mismatch: %w", err)
		}
		return nil
	case SchemeAPR1:
		got, err := apr1Crypt(password, entry.Hash)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(entry.Hash)) != 1 {
			return errors.New("htpasswd: password mismatch")
		}
		return nil
	case SchemeSHA1:
		sum := sha1.Sum([]byte(password))
		want := "{SHA}" + base64.StdEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(want), []byte(entry.Hash)) != 1 {
			return errors.New("htpasswd: password mismatch")
		}
		return nil
	case SchemePlain:
		if subtle.ConstantTimeCompare([]byte(entry.Hash), []byte(password)) != 1 {
			return errors.New("htpasswd: password mismatch")
		}
		return nil
	default:
		return errors.New("htpasswd: unsupported password scheme")
	}
}

// Parse читает содержимое htpasswd из r и возвращает разобранный снимок.
//
// Некорректные строки сообщаются через возвращённую ошибку; строки, которые
// синтаксически верны, но используют неподдерживаемую схему, пропускаются и
// сообщаются как предупреждения.
func Parse(r io.Reader) (*File, []string, error) {
	f := New()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	var firstErr error
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		user, hash, ok := strings.Cut(text, ":")
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("line %d: missing ':' separator", line)
			}
			continue
		}
		user = strings.TrimSpace(user)
		hash = strings.TrimSpace(hash)
		if user == "" {
			if firstErr == nil {
				firstErr = fmt.Errorf("line %d: empty user name", line)
			}
			continue
		}
		if hash == "" {
			if firstErr == nil {
				firstErr = fmt.Errorf("line %d: empty password hash for user %q", line, user)
			}
			continue
		}
		scheme, err := detectScheme(hash)
		if err != nil {
			detail := fmt.Errorf("line %d: user %q: %w", line, user, err)
			if errors.Is(err, errUnsupportedScheme) {
				delete(f.users, user)
				f.disabled[user] = true
				f.warnings = append(f.warnings, detail.Error())
			} else if firstErr == nil {
				firstErr = detail
			}
			continue
		}
		delete(f.disabled, user)
		f.users[user] = Entry{Scheme: scheme, Hash: hash}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return f, f.warnings, firstErr
}

// LoadFile разбирает один файл htpasswd.
func LoadFile(path string) (*File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	f, warnings, err := Parse(fh)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f.sources = []string{path}
	f.warnings = warnings
	return f, nil
}

// LoadFiles разбирает и объединяет несколько файлов htpasswd.
//
// Для одного и того же имени пользователя более поздние файлы имеют
// приоритет над более ранними. Возвращённый снимок хранит список источников
// в порядке загрузки.
func LoadFiles(paths []string) (*File, error) {
	if len(paths) == 0 {
		return New(), nil
	}
	merged := New()
	for _, path := range paths {
		f, err := LoadFile(path)
		if err != nil {
			return nil, err
		}
		for user := range f.disabled {
			delete(merged.users, user)
		}
		for user, entry := range f.users {
			merged.users[user] = entry
		}
		merged.warnings = append(merged.warnings, f.warnings...)
	}
	merged.sources = append(merged.sources, paths...)
	return merged, nil
}

var errUnsupportedScheme = errors.New("unsupported hash scheme")

// detectScheme определяет схему хранения пароля по сохранённому хэшу.
func detectScheme(hash string) (Scheme, error) {
	switch {
	case hash == "":
		return SchemeUnknown, errors.New("empty password hash")
	case strings.HasPrefix(hash, "$2y$"), strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"):
		if err := checkBcrypt(hash); err != nil {
			return SchemeUnknown, err
		}
		return SchemeBcrypt, nil
	case strings.HasPrefix(hash, "$apr1$"):
		if err := checkAPR1(hash); err != nil {
			return SchemeUnknown, err
		}
		return SchemeAPR1, nil
	case strings.HasPrefix(hash, "{SHA}"):
		digest, err := base64.StdEncoding.Strict().DecodeString(hash[len("{SHA}"):])
		if err != nil || len(digest) != sha1.Size {
			return SchemeUnknown, errors.New("invalid SHA-1 hash")
		}
		return SchemeSHA1, nil
	case strings.HasPrefix(hash, "$"):
		end := strings.IndexByte(hash[1:], '$') + 1
		return SchemeUnknown, fmt.Errorf("%w %q", errUnsupportedScheme, hash[:end+1])
	case len(hash) == 13:
		return SchemeUnknown, fmt.Errorf("%w: legacy DES crypt(3), use bcrypt (htpasswd -B)", errUnsupportedScheme)
	default:
		return SchemePlain, nil
	}
}

var bcryptEncoding = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding).Strict()

func checkBcrypt(hash string) error {
	if len(hash) != 60 || hash[6] != '$' || hash[4] < '0' || hash[4] > '9' || hash[5] < '0' || hash[5] > '9' {
		return errors.New("invalid bcrypt hash format")
	}
	if _, err := bcryptEncoding.DecodeString(hash[7:29]); err != nil {
		return errors.New("invalid bcrypt salt")
	}
	if _, err := bcryptEncoding.DecodeString(hash[29:]); err != nil {
		return errors.New("invalid bcrypt digest")
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		return fmt.Errorf("invalid bcrypt hash: %w", err)
	}
	return nil
}
