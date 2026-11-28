package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
)

// serviceCache хранит разобранное содержимое базы служб.
var serviceCache struct {
	once   sync.Once
	byName map[string]uint16
}

// lookupService разрешает имя службы, например «http», в номер порта.
//
// Поиск выполняется по файлу /etc/services, если он доступен. Имена, которые
// не найдены, считаются неизвестными.
func lookupService(name string) (uint16, bool) {
	serviceCache.once.Do(func() {
		serviceCache.byName = map[string]uint16{}
		fh, err := os.Open("/etc/services")
		if err != nil {
			return
		}
		defer fh.Close()

		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			line := sc.Text()
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			// Порт записывается как «номер», «номер/tcp» или
			// «номер/udp».
			portField := fields[1]
			if i := strings.IndexByte(portField, '/'); i >= 0 {
				portField = portField[:i]
			}
			port, err := strconv.ParseUint(portField, 10, 16)
			if err != nil {
				continue
			}
			// Первое определение имени побеждает, что соответствует
			// поведению getaddrinfo и getservbyname.
			key := strings.ToLower(fields[0])
			if _, exists := serviceCache.byName[key]; !exists {
				serviceCache.byName[key] = uint16(port)
			}
		}
	})

	port, ok := serviceCache.byName[strings.ToLower(name)]
	return port, ok
}
