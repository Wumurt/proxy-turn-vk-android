// SPDX-License-Identifier: MIT
// raw_test.go — раздача downlink по соединениям клиента в raw-IP режиме.
//
// Цена ошибки здесь — не отказ, а тихо неверная маршрутизация: пакет уходит
// не тому устройству либо в соединение, которого уже нет. Поэтому проверяется
// не «функция что-то вернула», а куда именно уходит трафик после отключения
// устройства и как ведёт себя очередь, когда relay не успевает.

package main

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// ─── Тестовые соединения ───

type fakeConn struct {
	mu      sync.Mutex
	writes  int
	release chan struct{} // если не nil, Write ждёт закрытия канала
}

func (c *fakeConn) Write(b []byte) (int, error) {
	if c.release != nil {
		<-c.release
	}
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return len(b), nil
}

func (c *fakeConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

func (c *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *fakeConn) Close() error                     { return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return nil }
func (c *fakeConn) RemoteAddr() net.Addr             { return nil }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// Роутер без TUN: register/unregister/pickDownlinkConn работают только с
// картой сессий, файл им не нужен.
func testRouter() *rawRouter {
	return &rawRouter{sessions: map[string]*rawClientSessions{}}
}

// ─── Размер chunk'а ───

/*
Пороги обязаны совпадать с chunkSizeFor из go_client/dispatcher.go: это
отдельный Go-модуль со своим go.mod, общий код не переиспользуется, а
поведение сторон должно быть симметричным. Та же таблица закреплена в
go_client/dispatcher_test.go — разъедутся копии, упадёт одна из них.
*/
func TestDownlinkChunkSizeThresholds(t *testing.T) {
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
		if got := downlinkChunkSizeFor(tc.pktSize); got != tc.want {
			t.Errorf("downlinkChunkSizeFor(%d) = %d, ожидалось %d", tc.pktSize, got, tc.want)
		}
	}
}

func TestDownlinkChunkSizeGrowsWithPacketSize(t *testing.T) {
	// Крупные пакеты группируются покрупнее, мелкие переключаются быстрее —
	// инвариант, ради которого таблица и существует.
	prev := 0
	for _, size := range []int{50, 200, 500, 900, 1400} {
		got := downlinkChunkSizeFor(size)
		if got < prev {
			t.Fatalf("chunk для %d байт = %d, меньше предыдущего %d", size, got, prev)
		}
		prev = got
	}
}

// ─── Выбор соединения ───

func TestPickDownlinkConnWithoutSessionReturnsNil(t *testing.T) {
	r := testRouter()
	if w := r.pickDownlinkConn("10.8.0.2", 500); w != nil {
		t.Fatal("для неизвестного адреса выдан воркер")
	}
}

func TestPickDownlinkConnWithEmptySessionReturnsNil(t *testing.T) {
	r := testRouter()
	r.sessions["10.8.0.2"] = &rawClientSessions{}
	if w := r.pickDownlinkConn("10.8.0.2", 500); w != nil {
		t.Fatal("для сессии без соединений выдан воркер")
	}
}

func TestPickDownlinkConnWithSingleWorkerAlwaysReturnsIt(t *testing.T) {
	r := testRouter()
	w := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", w)

	for i := 0; i < 200; i++ {
		if got := r.pickDownlinkConn("10.8.0.2", 1500); got != w {
			t.Fatalf("пакет %d ушёл не в единственное соединение", i)
		}
	}
}

// Мелкие пакеты (chunk = 1) переключают соединение на каждом пакете.
func TestPickDownlinkConnAlternatesOnSmallPackets(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", first)
	defer r.unregister("10.8.0.2", second)

	seen := []*downlinkWorker{}
	for i := 0; i < 4; i++ {
		seen = append(seen, r.pickDownlinkConn("10.8.0.2", 50))
	}
	if seen[0] != first || seen[1] != second || seen[2] != first || seen[3] != second {
		t.Fatal("при chunk = 1 соединения не чередуются на каждом пакете")
	}
}

// Крупные пакеты держатся одного соединения ровно chunk раз: смена чаще
// означала бы reorder на клиенте и просадку cwnd.
func TestPickDownlinkConnHoldsChunkOnLargePackets(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", first)
	defer r.unregister("10.8.0.2", second)

	chunk := downlinkChunkSizeFor(1500)
	for i := 0; i < chunk; i++ {
		if got := r.pickDownlinkConn("10.8.0.2", 1500); got != first {
			t.Fatalf("пакет %d из %d ушёл в другое соединение раньше времени", i, chunk)
		}
	}
	if got := r.pickDownlinkConn("10.8.0.2", 1500); got != second {
		t.Fatalf("после %d пакетов соединение не сменилось", chunk)
	}
}

// Долгий chunk не должен залипать: если пакеты идут редко, соединение
// переключается по времени, а не только по счёту.
func TestPickDownlinkConnSwitchesAfterDwell(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", first)
	defer r.unregister("10.8.0.2", second)

	if got := r.pickDownlinkConn("10.8.0.2", 1500); got != first {
		t.Fatal("первый пакет ушёл не в первое соединение")
	}
	// Отматываем начало chunk'а назад, как будто пакетов долго не было.
	r.mu.Lock()
	r.sessions["10.8.0.2"].chunkStartTs = time.Now().UnixMilli() - downlinkMaxDwellMS - 1
	r.mu.Unlock()

	if got := r.pickDownlinkConn("10.8.0.2", 1500); got != second {
		t.Fatalf("через %d мс простоя соединение не сменилось", downlinkMaxDwellMS)
	}
}

// ─── Учёт соединений клиента ───

func TestRegisterKeepsBothDevicesOfOneClient(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", first)
	defer r.unregister("10.8.0.2", second)

	r.mu.RLock()
	got := len(r.sessions["10.8.0.2"].workers)
	r.mu.RUnlock()
	if got != 2 {
		t.Fatalf("у клиента %d соединений, ожидалось 2", got)
	}
}

func TestRegisterKeepsClientsApart(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.3", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", first)
	defer r.unregister("10.8.0.3", second)

	if got := r.pickDownlinkConn("10.8.0.2", 500); got != first {
		t.Fatal("пакет для 10.8.0.2 ушёл в чужое соединение")
	}
	if got := r.pickDownlinkConn("10.8.0.3", 500); got != second {
		t.Fatal("пакет для 10.8.0.3 ушёл в чужое соединение")
	}
}

func TestUnregisterRemovesOnlyThatWorker(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", second)

	r.unregister("10.8.0.2", first)

	for i := 0; i < 10; i++ {
		got := r.pickDownlinkConn("10.8.0.2", 50)
		if got == first {
			t.Fatal("пакет ушёл в отключённое соединение")
		}
		if got != second {
			t.Fatalf("пакет %d ушёл неизвестно куда", i)
		}
	}
}

// Самое важное: после ухода последнего устройства трафик клиента не должен
// уходить никуда. Оставшаяся сессия означала бы запись в закрытое соединение.
func TestUnregisterLastWorkerDropsTheSession(t *testing.T) {
	r := testRouter()
	w := r.register("10.8.0.2", &fakeConn{}, "unknown")
	r.unregister("10.8.0.2", w)

	if got := r.pickDownlinkConn("10.8.0.2", 500); got != nil {
		t.Fatal("после отключения последнего устройства выдан воркер")
	}
	r.mu.RLock()
	_, exists := r.sessions["10.8.0.2"]
	r.mu.RUnlock()
	if exists {
		t.Fatal("пустая сессия осталась в карте")
	}
}

// rrIndex указывает на позицию в срезе; после удаления он может оказаться за
// границей, и следующий pick запаниковал бы.
func TestUnregisterResetsOutOfRangeRoundRobinIndex(t *testing.T) {
	r := testRouter()
	first := r.register("10.8.0.2", &fakeConn{}, "unknown")
	second := r.register("10.8.0.2", &fakeConn{}, "unknown")

	// Ставим индекс на последнее соединение и удаляем его.
	r.mu.Lock()
	r.sessions["10.8.0.2"].rrIndex = 1
	r.mu.Unlock()
	r.unregister("10.8.0.2", second)
	defer r.unregister("10.8.0.2", first)

	if got := r.pickDownlinkConn("10.8.0.2", 500); got != first {
		t.Fatal("после удаления индекс round-robin указывает не туда")
	}
}

func TestUnregisterUnknownWorkerIsHarmless(t *testing.T) {
	r := testRouter()
	kept := r.register("10.8.0.2", &fakeConn{}, "unknown")
	defer r.unregister("10.8.0.2", kept)

	stranger := newDownlinkWorker(&fakeConn{}, "unknown")
	r.unregister("10.8.0.2", stranger) // не должно ни паниковать, ни трогать kept

	r.mu.RLock()
	got := len(r.sessions["10.8.0.2"].workers)
	r.mu.RUnlock()
	if got != 1 {
		t.Fatalf("у клиента осталось %d соединений, ожидалось 1", got)
	}
}

func TestUnregisterOfUnknownClientIsHarmless(t *testing.T) {
	r := testRouter()
	w := newDownlinkWorker(&fakeConn{}, "unknown")
	r.unregister("10.8.0.99", w) // адреса нет в карте
}

// ─── Очередь воркера ───

func TestWorkerWritesEnqueuedPackets(t *testing.T) {
	conn := &fakeConn{}
	w := newDownlinkWorker(conn, "unknown")

	for i := 0; i < 5; i++ {
		if !w.enqueue(make([]byte, 100)) {
			t.Fatalf("пакет %d не принят пустой очередью", i)
		}
	}
	w.stop() // дожидается, пока воркер допишет очередь

	if got := conn.writeCount(); got != 5 {
		t.Fatalf("записано %d пакетов, ожидалось 5", got)
	}
}

/*
Отстающий relay не должен ни блокировать раздачу, ни копить очередь без
границ: пакет дропается. Раньше downlinkLoop писал в conn синхронно, и один
медленный клиент останавливал downlink всем остальным.
*/
func TestEnqueueDropsInsteadOfBlockingWhenRelayStalls(t *testing.T) {
	release := make(chan struct{})
	conn := &fakeConn{release: release}
	w := newDownlinkWorker(conn, "unknown")
	defer func() {
		close(release)
		w.stop()
	}()

	accepted := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < downlinkWorkerBuf*4; i++ {
			if !w.enqueue(make([]byte, 100)) {
				return
			}
			accepted++
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("enqueue заблокировался на застрявшем соединении")
	}

	// В канале помещается downlinkWorkerBuf пакетов, ещё один может быть уже
	// вынут воркером и ждать в Write.
	if accepted < downlinkWorkerBuf || accepted > downlinkWorkerBuf+1 {
		t.Fatalf("принято %d пакетов, ожидалось %d или %d",
			accepted, downlinkWorkerBuf, downlinkWorkerBuf+1)
	}
}

func TestStopWaitsForQueuedPacketsToBeWritten(t *testing.T) {
	conn := &fakeConn{}
	w := newDownlinkWorker(conn, "unknown")

	const packets = 50
	for i := 0; i < packets; i++ {
		if !w.enqueue(make([]byte, 100)) {
			t.Fatalf("пакет %d не принят", i)
		}
	}
	w.stop()

	if got := conn.writeCount(); got != packets {
		t.Fatalf("после stop записано %d пакетов из %d — очередь брошена", got, packets)
	}
}
