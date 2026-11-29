package htpasswd

import (
	"crypto/md5"
	"errors"
	"fmt"
	"strings"
)

// apr1Magic — префикс идентификатора схемы Apache MD5.
const apr1Magic = "$apr1$"

// apr1Crypt реализует алгоритм паролей Apache MD5 (APR1).
//
// Алгоритм является общеизвестным и опубликованным; он реализован здесь,
// чтобы не зависеть от системной crypt(3) через cgo. Реализация следует
// эталонному коду из apr-util (crypto/apr_md5.c).
func apr1Crypt(password, hash string) (string, error) {
	if !strings.HasPrefix(hash, apr1Magic) {
		return "", fmt.Errorf("htpasswd: not an APR1 hash: %q", hash)
	}
	rest := hash[len(apr1Magic):]
	idx := strings.IndexByte(rest, '$')
	if idx < 0 {
		return "", errors.New("htpasswd: malformed APR1 hash: missing salt terminator")
	}
	salt := rest[:idx]
	if len(salt) > 8 {
		salt = salt[:8]
	}
	if salt == "" {
		return "", errors.New("htpasswd: malformed APR1 hash: empty salt")
	}
	return apr1Magic + salt + "$" + apr1Sum([]byte(password), []byte(salt)), nil
}

// checkAPR1 проверяет структуру хэша APR1.
func checkAPR1(hash string) error {
	if !strings.HasPrefix(hash, apr1Magic) {
		return errors.New("htpasswd: not an APR1 hash")
	}
	rest := hash[len(apr1Magic):]
	idx := strings.IndexByte(rest, '$')
	if idx < 0 {
		return errors.New("htpasswd: malformed APR1 hash: missing salt terminator")
	}
	if idx == 0 {
		return errors.New("htpasswd: malformed APR1 hash: empty salt")
	}
	if idx > 8 {
		return errors.New("htpasswd: malformed APR1 hash: salt exceeds 8 characters")
	}
	digest := rest[idx+1:]
	if len(digest) != 22 {
		return fmt.Errorf("htpasswd: malformed APR1 hash: digest has %d characters, want 22", len(digest))
	}
	for i := 0; i < len(digest); i++ {
		if !strings.ContainsRune(apr1Alphabet, rune(digest[i])) {
			return fmt.Errorf("htpasswd: malformed APR1 hash: invalid character %q in digest", digest[i])
		}
	}
	return nil
}

// apr1Sum вычисляет 22-символьный дайджест APR1 для пароля и соли.
func apr1Sum(password, salt []byte) string {
	return apr1Encode(apr1Digest(password, salt))
}

// apr1Digest выполняет необработанное вычисление хэша APR1.
//
// Схема представляет собой вариант Apache от итерированной конструкции на
// основе MD5:
//
//  1. ctx = MD5(password + magic + salt)
//  2. final = MD5(password + salt + password)
//  3. ctx поглощает final, обрезанный до остатка длины пароля
//  4. ctx поглощает по одному байту на каждое деление длины пароля вдвое:
//     нулевой байт для нечётных значений и первый байт пароля для чётных
//  5. final = MD5(ctx)
//  6. 1000 раундов с чередованием пароля и дайджеста, причём соль и пароль
//     подмешиваются в зависимости от счётчика раундов
//
// Магической строкой является литерал "$apr1$".
func apr1Digest(password, salt []byte) []byte {
	// Этап 1: пароль, магическая строка и соль.
	ctx := md5.New()
	ctx.Write(password)
	ctx.Write([]byte(apr1Magic))
	ctx.Write(salt)

	// Этап 2: дайджест пароля, соли и пароля в третий раз.
	alt := md5.New()
	alt.Write(password)
	alt.Write(salt)
	alt.Write(password)
	final := alt.Sum(nil)

	// Этап 3: повторное добавление дайджеста, обрезанного до остатка
	// длины.
	for pl := len(password); pl > 0; pl -= len(final) {
		n := pl
		if n > len(final) {
			n = len(final)
		}
		ctx.Write(final[:n])
	}

	// Этап 4: по одному байту на каждое деление длины пароля вдвое. Для
	// нечётных значений используется нулевой байт, для чётных — первый
	// байт пароля.
	zero := []byte{0}
	for i := len(password); i != 0; i >>= 1 {
		if i&1 != 0 {
			ctx.Write(zero)
		} else {
			ctx.Write(password[:1])
		}
	}

	// Этап 5: полученный дайджест становится состоянием для последних
	// раундов.
	sum := ctx.Sum(nil)

	// Этап 6: 1000 раундов дайджеста с подмешиванием пароля и соли.
	for i := 0; i < 1000; i++ {
		round := md5.New()
		if i&1 != 0 {
			round.Write(password)
		} else {
			round.Write(sum)
		}
		if i%3 != 0 {
			round.Write(salt)
		}
		if i%7 != 0 {
			round.Write(password)
		}
		if i&1 != 0 {
			round.Write(sum)
		} else {
			round.Write(password)
		}
		sum = round.Sum(nil)
	}
	return sum
}

// apr1Alphabet — алфавит base64, используемый в дайджесте APR1.
const apr1Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// apr1Encode кодирует дайджест алфавитом base64 из APR1.
//
// 16-байтный дайджест кодируется в шесть групп: пять групп по три байта,
// разложенных по дайджесту и дающих по четыре символа, и оставшийся байт,
// кодируемый в два символа; всего получается 22 символа.
func apr1Encode(digest []byte) string {
	var out [22]byte
	pos := 0

	put := func(v uint32, n int) {
		for i := 0; i < n; i++ {
			out[pos] = apr1Alphabet[v&0x3f]
			pos++
			v >>= 6
		}
	}

	put(uint32(digest[0])<<16|uint32(digest[6])<<8|uint32(digest[12]), 4)
	put(uint32(digest[1])<<16|uint32(digest[7])<<8|uint32(digest[13]), 4)
	put(uint32(digest[2])<<16|uint32(digest[8])<<8|uint32(digest[14]), 4)
	put(uint32(digest[3])<<16|uint32(digest[9])<<8|uint32(digest[15]), 4)
	put(uint32(digest[4])<<16|uint32(digest[10])<<8|uint32(digest[5]), 4)
	put(uint32(digest[11]), 2)

	return string(out[:])
}
