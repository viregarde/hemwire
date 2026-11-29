package server

import (
	"bufio"
	"io"

	"hemwire/internal/relay"
)

// pendingPayload — полезная нагрузка, прочитанная вместе с запросом.
//
// Буфер чтения протокола может содержать данные, присланные клиентом сразу
// после запроса. Эти данные не должны теряться: они передаются назначению
// сразу после установления соединения, в том же порядке, в каком были
// получены.
type pendingPayload struct {
	// data — прочитанные данные.
	data []byte
}

// takePendingPayload забирает данные, уже прочитанные из сокета.
//
// Возвращаются ровно те байты, которые были прочитаны вместе с запросом:
// ожидание дополнительных данных из сети не выполняется, поэтому размер
// накопленной нагрузки не зависит от того, как клиент разбил запрос на
// пакеты.
func takePendingPayload(reader *bufio.Reader) pendingPayload {
	size := reader.Buffered()
	if size == 0 {
		return pendingPayload{}
	}
	// Peek не изменяет содержимое буфера и не читает из сокета: нужны
	// только уже прочитанные байты.
	data, err := reader.Peek(size)
	if err != nil {
		return pendingPayload{}
	}
	payload := make([]byte, size)
	copy(payload, data)
	// Буфер освобождается: данные передаются напрямую, повторное чтение
	// из него привело бы к дублированию.
	reader.Discard(size)
	return pendingPayload{data: payload}
}

// empty сообщает, нет ли накопленной нагрузки.
func (p pendingPayload) empty() bool {
	return len(p.data) == 0
}

// forward передаёт накопленную нагрузку назначению.
//
// Возвращается число переданных байт и ошибка. Короткая запись учитывается:
// данные передаются полностью либо операция прерывается ошибкой.
func (p pendingPayload) forward(target io.Writer, counter relay.Counter) (int64, error) {
	if len(p.data) == 0 {
		return 0, nil
	}
	n, err := writeFull(target, p.data)
	if counter != nil {
		counter.AddIn(n)
	}
	return n, err
}

// writeFull передаёт данные полностью.
//
// Функция возвращает ошибку, если запись не удалась или не продвинула
// данные: короткая запись без ошибки не должна приводить к потере данных.
func writeFull(w io.Writer, data []byte) (int64, error) {
	var total int64
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			total += int64(n)
			data = data[n:]
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
