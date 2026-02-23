package utils

import (
	"bytes"
	"strings"
	"sync"
)

var (
	bufferPool = sync.Pool{
		New: func() interface{} {
			return bytes.NewBuffer(make([]byte, 0, 1024))
		},
	}

	stringBuilderPool = sync.Pool{
		New: func() interface{} {
			return new(strings.Builder)
		},
	}

	byteSlicePool = sync.Pool{
		New: func() interface{} {
			b := make([]byte, 0, 4096)
			return &b
		},
	}

	mapPool = sync.Pool{
		New: func() interface{} {
			m := make(map[string]string)
			return &m
		},
	}
)

func GetBuffer() *bytes.Buffer {
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

func PutBuffer(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	if buf.Cap() > 1024*1024 {
		return
	}
	bufferPool.Put(buf)
}

func GetStringBuilder() *strings.Builder {
	sb := stringBuilderPool.Get().(*strings.Builder)
	sb.Reset()
	return sb
}

func PutStringBuilder(sb *strings.Builder) {
	if sb == nil {
		return
	}
	if sb.Cap() > 1024*1024 {
		return
	}
	stringBuilderPool.Put(sb)
}

func GetByteSlice() *[]byte {
	bs := byteSlicePool.Get().(*[]byte)
	*bs = (*bs)[:0]
	return bs
}

func PutByteSlice(bs *[]byte) {
	if bs == nil {
		return
	}
	if cap(*bs) > 1024*1024 {
		return
	}
	byteSlicePool.Put(bs)
}

func GetStringMap() *map[string]string {
	m := mapPool.Get().(*map[string]string)
	for k := range *m {
		delete(*m, k)
	}
	return m
}

func PutStringMap(m *map[string]string) {
	if m == nil {
		return
	}
	if len(*m) > 1000 {
		return
	}
	mapPool.Put(m)
}

type ObjectPool[T any] struct {
	pool sync.Pool
}

func NewObjectPool[T any](factory func() T) *ObjectPool[T] {
	return &ObjectPool[T]{
		pool: sync.Pool{
			New: func() interface{} {
				return factory()
			},
		},
	}
}

func (p *ObjectPool[T]) Get() T {
	return p.pool.Get().(T)
}

func (p *ObjectPool[T]) Put(obj T) {
	p.pool.Put(obj)
}

type LimitedPool struct {
	mu      sync.Mutex
	objects []interface{}
	maxSize int
	factory func() interface{}
}

func NewLimitedPool(maxSize int, factory func() interface{}) *LimitedPool {
	return &LimitedPool{
		objects: make([]interface{}, 0, maxSize),
		maxSize: maxSize,
		factory: factory,
	}
}

func (p *LimitedPool) Get() interface{} {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.objects) == 0 {
		return p.factory()
	}

	obj := p.objects[len(p.objects)-1]
	p.objects = p.objects[:len(p.objects)-1]
	return obj
}

func (p *LimitedPool) Put(obj interface{}) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.objects) >= p.maxSize {
		return
	}

	p.objects = append(p.objects, obj)
}

func (p *LimitedPool) Size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.objects)
}

type SlicePool[T any] struct {
	mu      sync.Mutex
	slices  [][]T
	maxSize int
	initCap int
}

func NewSlicePool[T any](maxSize, initCap int) *SlicePool[T] {
	return &SlicePool[T]{
		slices:  make([][]T, 0, maxSize),
		maxSize: maxSize,
		initCap: initCap,
	}
}

func (p *SlicePool[T]) Get() []T {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.slices) == 0 {
		return make([]T, 0, p.initCap)
	}

	idx := len(p.slices) - 1
	slice := p.slices[idx]
	p.slices = p.slices[:idx]
	return slice[:0]
}

func (p *SlicePool[T]) Put(slice []T) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.slices) >= p.maxSize {
		return
	}

	if cap(slice) > p.initCap*4 {
		return
	}

	p.slices = append(p.slices, slice)
}

type PoolStats struct {
	BufferGets        int64
	BufferPuts        int64
	StringBuilderGets int64
	StringBuilderPuts int64
	ByteSliceGets     int64
	ByteSlicePuts     int64
	MapGets           int64
	MapPuts           int64
}

var (
	poolStats     PoolStats
	poolStatsLock sync.Mutex
)

func RecordBufferGet() {
	poolStatsLock.Lock()
	poolStats.BufferGets++
	poolStatsLock.Unlock()
}

func RecordBufferPut() {
	poolStatsLock.Lock()
	poolStats.BufferPuts++
	poolStatsLock.Unlock()
}

func GetPoolStats() PoolStats {
	poolStatsLock.Lock()
	defer poolStatsLock.Unlock()
	return poolStats
}

func ResetPoolStats() {
	poolStatsLock.Lock()
	defer poolStatsLock.Unlock()
	poolStats = PoolStats{}
}
