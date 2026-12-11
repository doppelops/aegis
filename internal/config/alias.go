package config

import (
	"bytes"
	"errors"

	"gopkg.in/yaml.v3"
)

// maxAliasValues is how many extra values YAML aliases may add to a config.
const maxAliasValues = 100_000

var errTooManyAliases = errors.New("decode config: YAML aliases expand into too many values")

// checkAliases refuses a document whose aliases stand for far more than it contains. Every alias to
// a list becomes its own copy when decoded, so a small document could use gigabytes of memory, and
// the YAML library's own limit does not see inside our list types.
func checkAliases(raw []byte) error {
	var doc yaml.Node
	// What does not parse is left empty here; the strict decode reports it.
	_ = yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc)
	if expandedValues(&doc, map[*yaml.Node]int{}) > writtenValues(&doc)+maxAliasValues {
		return errTooManyAliases
	}
	return nil
}

func writtenValues(n *yaml.Node) int {
	total := 1
	for _, child := range n.Content {
		total += writtenValues(child)
	}
	return total
}

// expandedValues counts the values under n with every alias written out, up to a ceiling.
func expandedValues(n *yaml.Node, known map[*yaml.Node]int) int {
	const ceiling = 1 << 30
	if n.Kind == yaml.AliasNode {
		return expandedValues(n.Alias, known)
	}
	if total, ok := known[n]; ok {
		return total
	}
	known[n] = ceiling // what an alias that contains itself counts as
	total := 1
	for _, child := range n.Content {
		total = min(total+expandedValues(child, known), ceiling)
	}
	known[n] = total
	return total
}
