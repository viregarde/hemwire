package server

import (
	"context"
	"net/netip"
	"sync"
)

// resolveCall — одно выполняющееся разрешение имени, общее для всех
// ожидающих вызовов.
type resolveCall struct {
	// done закрывается после публикации результата.
	done chan struct{}
	// addrs и err публикуются закрытием done.
	addrs []netip.Addr
	err   error
}

// resolveGroup дедуплицирует одновременные разрешения одного имени.
//
// Всплеск запросов к одному домену выполняет один DNS-запрос, а не по
// запросу на каждую сессию. Результат не кэшируется после завершения:
// следующее обращение получает свежие адреса.
type resolveGroup struct {
	mu    sync.Mutex
	calls map[string]*resolveCall
}

// do выполняет lookup для имени или присоединяется к уже идущему вызову.
//
// Ожидание общего вызова ограничивается контекстом ожидающего: отмена или
// таймаут одного клиента не отменяет разрешение для остальных. Сам lookup
// выполняется с контекстом инициатора без отмены, но с его предельным
// временем: бюджет разрешения задаёт конфигурация, а не судьба клиента.
func (g *resolveGroup) do(ctx context.Context, host string, lookup func(context.Context) ([]netip.Addr, error)) ([]netip.Addr, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*resolveCall)
	}
	if call, ok := g.calls[host]; ok {
		g.mu.Unlock()
		select {
		case <-call.done:
			return call.addrs, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &resolveCall{done: make(chan struct{})}
	g.calls[host] = call
	g.mu.Unlock()

	callCtx := context.WithoutCancel(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithDeadline(callCtx, deadline)
		defer cancel()
	}
	call.addrs, call.err = lookup(callCtx)

	g.mu.Lock()
	delete(g.calls, host)
	g.mu.Unlock()
	close(call.done)
	return call.addrs, call.err
}
