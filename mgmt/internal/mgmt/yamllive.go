package mgmt

// The daemon's config file has two owners. The site file (deploy/site.env.example) owns every key it has a setting for, and
// the install script renders them. The daemon's own config API owns the keys below (the SSID table, the per-AP secrets, the
// log level, DHCP option 120): a re-render keeps the values found in the installed file. "yaml-live merge RENDERED
// INSTALLED" prints the rendered file with those keys taken from the installed one; "yaml-live strip FILE" prints a file
// without them (what the install script compares to find a hand edit of anything else).

import (
	"bytes"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// LiveKeys are the config paths the daemon's config API owns.
var LiveKeys = [][]string{
	{"passpoint"},
	{"gtp", "control_echo"},
	{"gtp", "user_echo"},
	{"logging", "level"},
	{"radius", "clients"},
	{"ssids"},
	{"access", "dhcp", "pcscf_option_120"},
}

func parseDoc(b []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the file is not a YAML mapping")
	}
	return &doc, nil
}

func encodeDoc(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// mapGet returns the value node of key in a mapping node, and its index in Content.
func mapGet(m *yaml.Node, key string) (*yaml.Node, int) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], i
		}
	}
	return nil, -1
}

func getPath(root *yaml.Node, path []string) *yaml.Node {
	cur := root
	for _, k := range path {
		if cur == nil || cur.Kind != yaml.MappingNode {
			return nil
		}
		cur, _ = mapGet(cur, k)
	}
	return cur
}

// setPath puts value at path in root, making the mappings on the way.
func setPath(root *yaml.Node, path []string, value *yaml.Node) error {
	cur := root
	for i, k := range path {
		if cur.Kind != yaml.MappingNode {
			return fmt.Errorf("%s is not a mapping", path[i-1])
		}
		next, idx := mapGet(cur, k)
		if i == len(path)-1 {
			if next != nil {
				cur.Content[idx+1] = value
			} else {
				cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, value)
			}
			return nil
		}
		if next == nil {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}, next)
		}
		cur = next
	}
	return nil
}

func delPath(root *yaml.Node, path []string) {
	parent := root
	if len(path) > 1 {
		parent = getPath(root, path[:len(path)-1])
	}
	if parent == nil || parent.Kind != yaml.MappingNode {
		return
	}
	if _, idx := mapGet(parent, path[len(path)-1]); idx >= 0 {
		parent.Content = append(parent.Content[:idx], parent.Content[idx+2:]...)
	}
}

// LiveMerge is the rendered file with the live keys of the installed one.
func LiveMerge(rendered, installed []byte) ([]byte, error) {
	r, err := parseDoc(rendered)
	if err != nil {
		return nil, fmt.Errorf("the rendered file: %w", err)
	}
	i, err := parseDoc(installed)
	if err != nil {
		return nil, fmt.Errorf("the installed file: %w", err)
	}
	for _, p := range LiveKeys {
		if v := getPath(i.Content[0], p); v != nil {
			if err := setPath(r.Content[0], p, v); err != nil {
				return nil, err
			}
		}
	}
	return encodeDoc(r)
}

// LiveStrip is the file without the live keys.
func LiveStrip(b []byte) ([]byte, error) {
	d, err := parseDoc(b)
	if err != nil {
		return nil, err
	}
	for _, p := range LiveKeys {
		delPath(d.Content[0], p)
	}
	return encodeDoc(d)
}
