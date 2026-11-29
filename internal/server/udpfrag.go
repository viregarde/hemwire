package server

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"hemwire/internal/socks"
)

// Время ожидания фрагментов, установленное RFC 1928: неполная датаграмма
// отбрасывается, если остальные фрагменты не пришли за пять секунд.
const udpFragTimeout = 5 * time.Second

// Пределы очереди фрагментов: они защищают от истощения памяти при
// неполных или злонамеренных последовательностях.
const (
	// udpFragMaxSize — наибольший размер собираемой датаграммы.
	udpFragMaxSize = 65535
	// udpFragMaxQueues — наибольшее число одновременных очередей.
	udpFragMaxQueues = 256
)

// errFragInvalid — фрагмент не относится к собираемой последовательности.
var errFragInvalid = errors.New("invalid UDP fragment")

// udpDestination однозначно определяет назначение SOCKS UDP-запроса.
// Для домена addr содержит только порт, а domain — нормализованное имя.
type udpDestination struct {
	addr     netip.AddrPort
	domain   string
	isDomain bool
}

// udpDestinationOf возвращает канонический ключ назначения запроса.
func udpDestinationOf(request *socks.UDPRequest) udpDestination {
	dst := netip.AddrPortFrom(request.Dst.Addr().Unmap(), request.Dst.Port())
	if request.DstDomain != "" {
		return udpDestination{addr: dst, domain: socks.NormalizeDomain(request.DstDomain), isDomain: true}
	}
	return udpDestination{addr: dst}
}

// udpFragQueue — очередь фрагментов одной датаграммы.
type udpFragQueue struct {
	// fragments — фрагменты по номеру; индекс равен номеру фрагмента.
	fragments [][]byte
	// last — номер последнего полученного фрагмента.
	last int
	// size — суммарный размер собранных фрагментов.
	size int
	// expires — время, после которого очередь отбрасывается.
	expires time.Time
}

// udpReassembler собирает фрагментированные датаграммы.
//
// Фрагменты группируются по назначению: RFC 1928 требует собирать
// датаграмму, фрагменты которой пришли с одного адреса и порта клиента.
type udpReassembler struct {
	mu sync.Mutex
	// queues — очереди фрагментов по назначению, включая доменное имя.
	queues map[udpDestination]*udpFragQueue
	// now — функция получения текущего времени; она заменяется в тестах.
	now func() time.Time
}

// newUDPReassembler создаёт сборщик фрагментов.
func newUDPReassembler() *udpReassembler {
	return &udpReassembler{
		queues: make(map[udpDestination]*udpFragQueue),
		now:    time.Now,
	}
}

// add принимает фрагмент и возвращает собранную датаграмму.
//
// Возвращаемая полезная нагрузка непуста, только когда датаграмма собрана
// целиком. Фрагмент, не относящийся к последовательности, отбрасывается с
// ошибкой.
func (r *udpReassembler) add(dst udpDestination, frag byte, data []byte) ([]byte, error) {
	// Фрагмент с номером ноль и без признака конца — обычная датаграмма.
	if frag == socks.UDPFrag {
		return data, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	r.expire(now)

	number := int(frag & 0x7f)
	last := frag&socks.UDPFragEOL != 0
	if number == 0 {
		// Фрагмент с номером ноль и признаком конца — начало и конец
		// последовательности одновременно; датаграмма неполна.
		return nil, errFragInvalid
	}

	queue, ok := r.queues[dst]
	if !ok {
		if len(r.queues) >= udpFragMaxQueues {
			return nil, errFragInvalid
		}
		queue = &udpFragQueue{fragments: make([][]byte, 0, number+1)}
		r.queues[dst] = queue
	}
	queue.expires = now.Add(udpFragTimeout)

	// Спецификация требует переинициализировать очередь, если пришёл
	// фрагмент с номером меньше наибольшего обработанного: прежняя
	// последовательность не может быть завершена.
	if number < queue.last {
		queue.fragments = queue.fragments[:0]
		queue.last = 0
		queue.size = 0
	}
	if number <= len(queue.fragments) {
		// Фрагмент с таким номером уже получен.
		return nil, errFragInvalid
	}

	// Фрагменты хранятся по номеру: позиция в срезе равна номеру фрагмента
	// минус один. Данные копируются: вызывающий код переиспользует буфер,
	// в котором лежит датаграмма.
	for len(queue.fragments) < number-1 {
		queue.fragments = append(queue.fragments, nil)
	}
	stored := make([]byte, len(data))
	copy(stored, data)
	queue.fragments = append(queue.fragments, stored)
	queue.last = number
	queue.size += len(data)
	if queue.size > udpFragMaxSize {
		delete(r.queues, dst)
		return nil, errFragInvalid
	}

	// Последовательность завершена последним фрагментом.
	if !last {
		return nil, nil
	}
	if len(queue.fragments) != queue.last {
		// Не все фрагменты получены: датаграмма не собирается.
		return nil, nil
	}

	var payload []byte
	for _, part := range queue.fragments {
		if part == nil {
			// Пропущенный фрагмент: датаграмма неполна.
			return nil, nil
		}
		payload = append(payload, part...)
	}
	delete(r.queues, dst)
	return payload, nil
}

// expire удаляет очереди, у которых истёкло время ожидания.
//
// Функция вызывается с захваченным мьютексом.
func (r *udpReassembler) expire(now time.Time) {
	for dst, queue := range r.queues {
		if now.After(queue.expires) {
			delete(r.queues, dst)
		}
	}
}

// cleanup удаляет просроченные очереди.
//
// Вызывается периодически, чтобы освобождать память и при отсутствии
// новых пакетов.
func (r *udpReassembler) cleanup() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire(r.now())
}

// pending возвращает число ожидающих сборки последовательностей.
func (r *udpReassembler) pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queues)
}
