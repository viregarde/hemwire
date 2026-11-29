// Package hostname задаёт единое представление имени для DNS и правил доступа.
package hostname

import (
	"errors"
	"strings"
)

var errInvalid = errors.New("invalid DNS host name")

// Canonical принимает ASCII-имя (включая IDNA в форме A-label) с необязательной конечной точкой.
func Canonical(name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 {
		return "", errInvalid
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errInvalid
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", errInvalid
			}
		}
	}
	return strings.ToLower(name), nil
}
