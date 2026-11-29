//go:build !linux

package relay

// kernelActivitySupported сообщает, доступен ли системный счётчик активности.
const kernelActivitySupported = false

// Activity возвращает признак недоступности счётчиков переданных байтов.
//
// На системах без Linux счётчики ядра недоступны, поэтому copy path
// отмечает активность по фактическим чтениям.
func (w *wrapTCPConn) Activity() (uint64, bool) {
	return 0, false
}
