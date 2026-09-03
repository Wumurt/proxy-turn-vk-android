// SPDX-License-Identifier: MIT
// dispatcher_test.go — пороги группировки пакетов по соединениям.

package main

import "testing"

/*
Та же таблица закреплена в server/raw_test.go у downlinkChunkSizeFor. Сервер и
клиент — отдельные Go-модули, общий код не переиспользуется, а поведение сторон
должно быть симметричным: разъедутся пороги — одна сторона начнёт менять
соединение чаще другой, и обратный трафик поедет с reorder, роняя cwnd. Тогда
упадёт один из этих двух тестов, а не связь у пользователя.
*/
func TestChunkSizeThresholds(t *testing.T) {
	for _, tc := range []struct {
		pktSize int
		want    int
	}{
		{0, 1},
		{1, 1},
		{100, 1},
		{101, 3},
		{300, 3},
		{301, 8},
		{700, 8},
		{701, 24},
		{1100, 24},
		{1101, 64},
		{1500, 64},
	} {
		if got := chunkSizeFor(tc.pktSize); got != tc.want {
			t.Errorf("chunkSizeFor(%d) = %d, ожидалось %d", tc.pktSize, got, tc.want)
		}
	}
}

func TestChunkSizeGrowsWithPacketSize(t *testing.T) {
	prev := 0
	for _, size := range []int{50, 200, 500, 900, 1400} {
		got := chunkSizeFor(size)
		if got < prev {
			t.Fatalf("chunk для %d байт = %d, меньше предыдущего %d", size, got, prev)
		}
		prev = got
	}
}
