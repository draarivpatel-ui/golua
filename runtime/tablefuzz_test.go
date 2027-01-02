package runtime_test

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	rt "github.com/arnodel/golua/runtime"
)

// FuzzTable does any sequence of operations on a table and on a Go map, and
// checks that they hold the same keys and values.  It also checks what the map
// can't tell: that the length is a border, and that a loop over the table
// that changes and removes values sees each key once.
//
// Each operation is three bytes: what to do, a key and a value.  A failure
// prints the operations.  To fuzz:
//
//	go test -run '^$' -fuzz FuzzTable ./runtime
func FuzzTable(f *testing.F) {
	// Fill an array, then walk it in each of the ways there are
	for how := byte(0); how < 8; how++ {
		var ops []byte
		for i := byte(1); i <= 5; i++ {
			ops = append(ops, opSet, firstInt+i, i, opSet, firstString+i, i)
		}
		f.Add(append(ops, opWalk, how, how))
	}
	f.Add([]byte{opFromSlice, 5, 2, opAppend, 0, 9, opPop, 0, 0, opPop, 0, 0, opCheck, 0, 0})
	f.Add([]byte{opWithCapacity, 7, 3, opSetIndex, firstFloat + 2, 1, opReset, firstInt + 2, 4})
	f.Add([]byte{opCheck, 0, 0, opSet, firstOther, 1, opCheck, 0, 0, opRemove, firstOther, 0})

	r := rt.New(nil)
	f.Cleanup(func() { r.Close(nil) })
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 3000 {
			return
		}
		// The fuzzer has no time limit for one input, but it does report the
		// input that made the process crash.
		timer := time.AfterFunc(10*time.Second, func() { panic("these operations take too long") })
		defer timer.Stop()
		if err := runTableOps(r.MainThread(), ops, func(string, ...any) {}); err != nil {
			runTableOps(r.MainThread(), ops, t.Logf)
			t.Fatal(err)
		}
	})
}

// The operations of FuzzTable
const (
	opSet          = iota // t[k] = v with Table.Set
	opSetIndex            // t[k] = v as Lua code does it
	opReset               // t[k] = v if t[k] isn't nil
	opRemove              // t[k] = nil with Table.Set
	opRemoveIndex         // t[k] = nil as Lua code does it
	opAppend              // t[#t + 1] = v
	opPop                 // t[#t] = nil
	opWalk                // go through the table, changing it on the way
	opFromSlice           // start again with a table made from a slice
	opWithCapacity        // start again with an empty table that has room
	opCheck               // check everything
	opCount
)

// The keys of FuzzTable, by the first byte of each kind
const (
	firstInt    = 7 // for the key 0: there are 7 negative ones
	firstFloat  = 128
	firstString = 176
	firstOther  = 208
)

// A tableKey is a key for a Lua table, with its equivalent for a Go map.
type tableKey struct {
	lua rt.Value
	id  any
}

var (
	keyTable = rt.TableValue(rt.NewTable())
	// A table to use as an "__index" metamethod
	tableWithX = func() rt.Value {
		t := rt.NewTable()
		t.Set(rt.StringValue("x"), rt.IntValue(1))
		return rt.TableValue(t)
	}()
	otherKeys = []any{
		"__index", "", "1", strings.Repeat("long", 50), true, false, keyTable,
		math.MaxInt64, math.MinInt64, math.MaxInt64 - 1, 1 << 40, 1<<40 + 1, 1 << 32,
		math.Copysign(0, -1), 0x1p53, 0x1p63, -0x1p63, 1e300, math.Inf(1), math.Inf(-1), math.SmallestNonzeroFloat64,
	}
)

func makeTableKey(b byte) tableKey {
	var x any
	switch {
	case b < firstFloat:
		x = int(b) - firstInt
	case b < firstString:
		x = float64(b-firstFloat) / 2
	case b < firstOther:
		x = fmt.Sprint("s", b-firstString)
	default:
		x = otherKeys[int(b-firstOther)%len(otherKeys)]
	}
	switch x := x.(type) {
	case int:
		return tableKey{rt.IntValue(int64(x)), int64(x)}
	case float64:
		// A float with the value of an integer is the same key as the integer
		if x == math.Trunc(x) && x >= -0x1p63 && x < 0x1p63 {
			return tableKey{rt.FloatValue(x), int64(x)}
		}
		return tableKey{rt.FloatValue(x), x}
	case string:
		// A copy, as equal strings must be the same key wherever they are
		return tableKey{rt.StringValue(strings.Clone(x)), x}
	case bool:
		return tableKey{rt.BoolValue(x), x}
	default:
		return tableKey{keyTable, "a table"}
	}
}

// tableKeyID gives the id of a key that comes from a table.
func tableKeyID(k rt.Value) any {
	if _, ok := k.TryTable(); ok {
		return "a table"
	}
	return k.Interface()
}

// A tableModel is a table and the map that it should be the same as.
type tableModel struct {
	thread *rt.Thread
	table  *rt.Table
	want   map[any]rt.Value
	log    func(string, ...any)
}

func runTableOps(thread *rt.Thread, ops []byte, log func(string, ...any)) error {
	m := tableModel{thread, rt.NewTable(), map[any]rt.Value{}, log}
	for ; len(ops) >= 3; ops = ops[3:] {
		if err := m.run(ops[0]%opCount, ops[1], ops[2]); err != nil {
			return err
		}
	}
	return m.check()
}

func (m *tableModel) run(op, kb, vb byte) error {
	k, v := makeTableKey(kb), rt.IntValue(int64(vb))
	switch vb {
	case 0:
		v = rt.BoolValue(false)
	case 1:
		v = tableWithX
	}
	switch op {
	case opSet:
		return m.set(k, v)
	case opSetIndex:
		return m.setIndex(k, v)
	case opReset:
		m.log("Reset(%v, %v)", k.id, v.Interface())
		_, has := m.want[k.id]
		if m.table.Reset(k.lua, v) != has {
			return fmt.Errorf("Reset(%v) returns %t", k.id, !has)
		}
		if has {
			m.want[k.id] = v
		}
	case opRemove:
		return m.set(k, rt.NilValue)
	case opRemoveIndex:
		return m.setIndex(k, rt.NilValue)
	case opAppend:
		n := m.table.Len() + 1
		return m.setIndex(tableKey{rt.IntValue(n), n}, v)
	case opPop:
		n := m.table.Len()
		return m.setIndex(tableKey{rt.IntValue(n), n}, rt.NilValue)
	case opWalk:
		return m.walk(kb, vb)
	case opFromSlice:
		values := make([]rt.Value, kb%20)
		m.want = map[any]rt.Value{}
		for i := range values {
			if vb>>(i%8)&1 == 0 {
				values[i] = v
				m.want[int64(i+1)] = v
			}
		}
		m.log("NewTableFromSlice(%d values, nils %08b)", len(values), vb)
		m.table = rt.NewTableFromSlice(values)
	case opWithCapacity:
		m.log("NewTableWithCapacity(%d, %d)", kb%40, vb%40)
		m.table = rt.NewTableWithCapacity(int(kb%40), int(vb%40))
		m.want = map[any]rt.Value{}
	case opCheck:
		return m.check()
	}
	return nil
}

func (m *tableModel) set(k tableKey, v rt.Value) error {
	m.log("Set(%v, %v)", k.id, v.Interface())
	_, has := m.want[k.id]
	if grown := m.table.Set(k.lua, v); grown != 0 && (has || v.IsNil()) {
		return fmt.Errorf("Set(%v) makes the table bigger", k.id)
	}
	m.model(k, v)
	return nil
}

func (m *tableModel) setIndex(k tableKey, v rt.Value) error {
	m.log("SetIndex(%v, %v)", k.id, v.Interface())
	m.model(k, v)
	return rt.SetIndex(m.thread, rt.TableValue(m.table), k.lua, v)
}

func (m *tableModel) model(k tableKey, v rt.Value) {
	if v.IsNil() {
		delete(m.want, k.id)
	} else {
		m.want[k.id] = v
	}
}

// walk goes through the table and changes or removes some of its values on the
// way.  It must see each key once, but may not see one that it has removed
// before getting to it.
func (m *tableModel) walk(how, other byte) error {
	m.log("walk %d, %d", how, other)
	seen := map[any]bool{}
	visit := func(k, v rt.Value) error {
		id := tableKeyID(k)
		m.log("  at %v", id)
		if seen[id] {
			return fmt.Errorf("the loop sees the key %v twice", id)
		}
		seen[id] = true
		if want, ok := m.want[id]; !ok || !sameValue(v, want) {
			return fmt.Errorf("the loop sees %v = %v, want %v", id, v.Interface(), want.Interface())
		}
		// Change or remove this key, and another one that is in the table.
		other += 37
		for i, key := range []tableKey{{k, id}, makeTableKey(other)} {
			if _, ok := m.want[key.id]; !ok {
				continue
			}
			var err error
			switch how >> (1 + 2*i) & 3 {
			case 1:
				err = m.set(key, rt.IntValue(int64(len(seen))))
			case 2:
				err = m.set(key, rt.NilValue)
			case 3:
				err = m.setIndex(key, rt.NilValue)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	if how&1 == 0 {
		for k := rt.NilValue; ; {
			next, v, ok := m.table.Next(k)
			if !ok {
				return fmt.Errorf("Next doesn't know the key %v", tableKeyID(k))
			}
			if next.IsNil() {
				break
			}
			if err := visit(next, v); err != nil {
				return err
			}
			k = next
		}
	} else {
		for k, v := range m.table.All() {
			if err := visit(k, v); err != nil {
				return err
			}
		}
	}
	for id := range m.want {
		if !seen[id] {
			return fmt.Errorf("the loop doesn't see the key %v", id)
		}
	}
	return m.check()
}

// check compares everything that can be asked of the table with the map.
func (m *tableModel) check() error {
	m.log("check")
	coll := rt.TableValue(m.table)
	for b := 0; b < 256; b++ {
		k := makeTableKey(byte(b))
		want := m.want[k.id]
		if got := m.table.Get(k.lua); !sameValue(got, want) {
			return fmt.Errorf("Get(%v) is %v, want %v", k.id, got.Interface(), want.Interface())
		}
		if got, err := rt.Index(m.thread, coll, k.lua); err != nil || !sameValue(got, want) {
			return fmt.Errorf("Index(%v) is %v (error: %v), want %v", k.id, got.Interface(), err, want.Interface())
		}
	}

	var keys []any
	isSequence := true
	for k := rt.NilValue; ; {
		next, v, ok := m.table.Next(k)
		if !ok {
			return fmt.Errorf("Next doesn't know the key %v", tableKeyID(k))
		}
		if next.IsNil() {
			break
		}
		id := tableKeyID(next)
		if want, ok := m.want[id]; !ok || !sameValue(v, want) {
			return fmt.Errorf("Next gives %v = %v, want %v", id, v.Interface(), want.Interface())
		}
		keys = append(keys, id)
		if len(keys) > len(m.want) {
			return fmt.Errorf("Next gives more than the %d keys of the table", len(m.want))
		}
		if i, ok := id.(int64); !ok || i < 1 || i > int64(len(m.want)) {
			isSequence = false
		}
		k = next
	}
	if len(keys) != len(m.want) {
		return fmt.Errorf("Next gives %d keys, want %d", len(keys), len(m.want))
	}
	i := 0
	for k := range m.table.All() {
		if i >= len(keys) || tableKeyID(k) != keys[i] {
			return fmt.Errorf("All gives the key %v at %d, where Next doesn't", tableKeyID(k), i)
		}
		i++
	}
	if i != len(keys) {
		return fmt.Errorf("All gives %d keys, want %d", i, len(keys))
	}

	n := m.table.Len()
	_, hasLast := m.want[n]
	_, hasNext := m.want[n+1]
	if n < 0 || n > 0 && !hasLast || hasNext {
		return fmt.Errorf("the length %d is not a border", n)
	}
	if got := m.table.IsSequence(); got != isSequence {
		return fmt.Errorf("IsSequence is %t", got)
	}

	// As a metatable, a table remembers which metamethods it doesn't have.
	object := rt.NewTable()
	object.SetMetatable(m.table)
	x, err := rt.Index(m.thread, rt.TableValue(object), rt.StringValue("x"))
	index, hasIndex := m.want["__index"]
	switch _, isTable := index.TryTable(); {
	case isTable && (err != nil || !sameValue(x, rt.IntValue(1))),
		!hasIndex && (err != nil || !x.IsNil()),
		hasIndex && !isTable && err == nil:
		return fmt.Errorf("with __index = %v, a field is %v (error: %v)", index.Interface(), x.Interface(), err)
	}
	return nil
}

func sameValue(x, y rt.Value) bool {
	same, _ := rt.RawEqual(x, y)
	return same
}
