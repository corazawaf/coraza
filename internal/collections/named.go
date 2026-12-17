// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/internal/corazarules"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// NamedCollection is a Collection that also keeps track of names.
type NamedCollection struct {
	*Map
}

var _ collection.Map = &NamedCollection{}

func NewCaseSensitiveNamedCollection(rv variables.RuleVariable) *NamedCollection {
	return &NamedCollection{
		Map: NewCaseSensitiveKeyMap(rv),
	}
}

func NewNamedCollection(rv variables.RuleVariable) *NamedCollection {
	return &NamedCollection{
		Map: NewMap(rv),
	}
}

// Add a value to some key
func (c *NamedCollection) Add(key string, value string) {
	c.Map.Add(key, value)
}

// Set will replace the key's value with this slice
func (c *NamedCollection) Set(key string, values []string) {
	c.Map.Set(key, values)
}

// SetIndex will place the value under the index
// If the index is higher than the current size of the CollectionMap
// it will be appended
func (c *NamedCollection) SetIndex(key string, index int, value string) {
	c.Map.SetIndex(key, index, value)
}

// Remove deletes the key from the CollectionMap
func (c *NamedCollection) Remove(key string) {
	c.Map.Remove(key)
}

func (c *NamedCollection) Len() int {
	return len(c.data)
}

// Data is an internal method used for serializing to JSON
func (c *NamedCollection) Data() map[string][]string {
	result := make(map[string][]string, len(c.data))
	for k, v := range c.data {
		result[k] = make([]string, len(v))
		for i, a := range v {
			result[k][i] = a.value
		}
	}
	return result
}

// Copy returns an independent deep copy of the collection.
func (c *NamedCollection) Copy() *NamedCollection {
	return &NamedCollection{Map: c.Map.Copy()}
}

// Name returns the name for the current CollectionMap
func (c *NamedCollection) Name() string {
	return c.Map.Name()
}

func (c *NamedCollection) Reset() {
	c.Map.Reset()
}

func (c *NamedCollection) Names(rv variables.RuleVariable) collection.Keyed {
	return &NamedCollectionNames{
		variable:   rv,
		collection: c,
	}
}

func (c *NamedCollection) Format(res *strings.Builder) {
	c.Map.Format(res)
}

func (c *NamedCollection) String() string {
	return fmt.Sprint(c.Map)
}

type NamedCollectionNames struct {
	variable   variables.RuleVariable
	collection *NamedCollection
}

func (c *NamedCollectionNames) FindRegex(key *regexp.Regexp) []types.MatchData {
	n := 0
	// Collect matching data slices in a single pass to avoid evaluating the regex twice per key.
	var matched [][]keyValue
	for _, k := range c.collection.keys {
		data := c.collection.data[k]
		if utils.MatchKeyRegex(key, k) {
			n += len(data)
			matched = append(matched, data)
		}
	}
	for k, data := range c.collection.aliases {
		if utils.MatchKeyRegex(key, k) {
			n += len(data)
			matched = append(matched, data)
		}
	}
	if n == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, n)
	res := make([]types.MatchData, n)
	i := 0
	for _, data := range matched {
		for _, d := range data {
			buf[i] = corazarules.MatchData{
				Variable_: c.variable,
				Key_:      d.key,
				Value_:    d.key,
			}
			res[i] = &buf[i]
			i++
		}
	}
	return res
}

func (c *NamedCollectionNames) FindString(key string) []types.MatchData {
	data := c.collection.data[key]
	if al := c.collection.aliases[key]; len(al) > 0 {
		data = append(data[:len(data):len(data)], al...)
	}
	if len(data) == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, len(data))
	res := make([]types.MatchData, len(data))
	for i, d := range data {
		buf[i] = corazarules.MatchData{
			Variable_: c.variable,
			Key_:      d.key,
			Value_:    d.key,
		}
		res[i] = &buf[i]
	}
	return res
}

// Get returns the names stored under key, as received, never the values.
func (c *NamedCollectionNames) Get(key string) []string {
	if !c.collection.isCaseSensitive {
		key = utils.ToLower(key)
	}
	data := c.collection.data[key]
	if len(data) == 0 {
		return nil
	}
	names := make([]string, len(data))
	for i, d := range data {
		names[i] = d.key
	}
	return names
}

// GetFirst returns the first name stored under key, as received, never the value.
func (c *NamedCollectionNames) GetFirst(key string) (string, bool) {
	if !c.collection.isCaseSensitive {
		key = utils.ToLower(key)
	}
	data := c.collection.data[key]
	if len(data) == 0 {
		return "", false
	}
	return data[0].key, true
}

func (c *NamedCollectionNames) FindAll() []types.MatchData {
	n := 0
	for _, data := range c.collection.data {
		n += len(data)
	}
	for _, data := range c.collection.aliases {
		n += len(data)
	}
	if n == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, n)
	res := make([]types.MatchData, n)
	i := 0
	for _, k := range c.collection.keys {
		for _, d := range c.collection.data[k] {
			buf[i] = corazarules.MatchData{
				Variable_: c.variable,
				Key_:      d.key,
				Value_:    d.key,
			}
			res[i] = &buf[i]
			i++
		}
	}
	for _, data := range c.collection.aliases {
		for _, d := range data {
			buf[i] = corazarules.MatchData{
				Variable_: c.variable,
				Key_:      d.key,
				Value_:    d.key,
			}
			res[i] = &buf[i]
			i++
		}
	}
	return res
}

func (c *NamedCollectionNames) Name() string {
	return c.variable.Name()
}

func (c *NamedCollectionNames) String() string {
	res := strings.Builder{}
	res.WriteString(c.variable.Name())
	res.WriteString(": ")
	firstOccurrence := true
	for _, k := range c.collection.keys {
		for _, d := range c.collection.data[k] {
			if !firstOccurrence {
				res.WriteString(",")
			}
			firstOccurrence = false
			res.WriteString(d.key)
		}
	}
	return res.String()
}
