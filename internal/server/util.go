package server

import "time"

// nowSeconds возвращает текущее время в секундах с начала эпохи.
func nowSeconds() int64 {
	return time.Now().Unix()
}
