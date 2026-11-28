//go:build !linux

package relay

// Activity возвращает признак недоступности счётчиков переданных байтов.
//
// На системах без Linux счётчики ядра недоступны, поэтому простой сессии
// определяется только предельным временем чтения.
func (w *wrapTCPConn) Activity() (uint64, bool) {
	return 0, false
}
