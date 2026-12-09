package domain

import "time"

// ScorePoint es un score con su hora.
type ScorePoint struct {
	At    time.Time `json:"at"`
	Score int       `json:"score"`
}

// MaxTracker lleva el máximo score local de las últimas 24 h con su hora
// (risk-scoring "Niveles nombrados"; lo usa la regla C1 de E2 y el
// heartbeat). Es una cola monótona de ventana deslizante: los valores
// quedan estrictamente decrecientes y, como el score es un entero de 0 a
// 100, nunca guarda más de 101 puntos. Exacto y acotado.
type MaxTracker struct {
	points []ScorePoint
}

// Record registra el score observado en now.
func (m *MaxTracker) Record(now time.Time, score int) {
	m.expire(now)
	for len(m.points) > 0 && m.points[len(m.points)-1].Score <= score {
		m.points = m.points[:len(m.points)-1]
	}
	m.points = append(m.points, ScorePoint{At: now, Score: score})
}

// Max devuelve el máximo de las últimas 24 h y la última hora en que se vio.
func (m *MaxTracker) Max(now time.Time) (int, time.Time) {
	m.expire(now)
	if len(m.points) == 0 {
		return 0, time.Time{}
	}
	return m.points[0].Score, m.points[0].At
}

// ReachedSince informa si el score llegó a min en las últimas 24 h.
func (m *MaxTracker) ReachedSince(now time.Time, min int) bool {
	s, _ := m.Max(now)
	return s >= min
}

// Points exporta el estado para persistirlo.
func (m *MaxTracker) Points() []ScorePoint {
	return append([]ScorePoint(nil), m.points...)
}

// Restore carga un estado guardado; descarta puntos fuera de orden.
func (m *MaxTracker) Restore(points []ScorePoint) {
	m.points = m.points[:0]
	for _, p := range points {
		if p.Score < 0 || p.Score > 100 {
			continue
		}
		if n := len(m.points); n > 0 && (p.Score >= m.points[n-1].Score || p.At.Before(m.points[n-1].At)) {
			continue
		}
		m.points = append(m.points, p)
	}
}

func (m *MaxTracker) expire(now time.Time) {
	cut := now.Add(-EvidenceWindow)
	i := 0
	for i < len(m.points) && m.points[i].At.Before(cut) {
		i++
	}
	if i > 0 {
		m.points = append(m.points[:0], m.points[i:]...)
	}
}
