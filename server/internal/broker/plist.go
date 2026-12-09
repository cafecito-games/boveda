// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package broker

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// parseApplePlist parses an Apple XML 1.0 property list into Go native values
// (map[string]any, []any, string, int64, float64, bool).
func parseApplePlist(data []byte) (any, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true

	rootStart, err := nextStartElement(decoder)
	if err != nil {
		return nil, fmt.Errorf("read plist root: %w", err)
	}
	if rootStart.Name.Local != "plist" {
		return nil, fmt.Errorf("expected <plist> root element, got <%s>", rootStart.Name.Local)
	}

	valueStart, err := nextStartElement(decoder)
	if err != nil {
		return nil, fmt.Errorf("read plist value: %w", err)
	}
	value, err := decodePlistValue(decoder, valueStart)
	if err != nil {
		return nil, err
	}

	for {
		token, tokenErr := decoder.Token()
		if errors.Is(tokenErr, io.EOF) {
			return nil, errors.New("unexpected EOF before </plist>")
		}
		if tokenErr != nil {
			return nil, fmt.Errorf("read plist closing tag: %w", tokenErr)
		}
		switch typed := token.(type) {
		case xml.EndElement:
			if typed.Name.Local != "plist" {
				return nil, fmt.Errorf("unexpected closing tag </%s>", typed.Name.Local)
			}
			return value, nil
		case xml.StartElement:
			return nil, fmt.Errorf("unexpected extra element <%s> inside <plist>", typed.Name.Local)
		case xml.CharData:
			if strings.TrimSpace(string(typed)) != "" {
				return nil, fmt.Errorf("unexpected character data %q inside <plist>", strings.TrimSpace(string(typed)))
			}
		}
	}
}

func nextStartElement(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch typed := token.(type) {
		case xml.StartElement:
			return typed, nil
		case xml.EndElement:
			return xml.StartElement{}, fmt.Errorf("unexpected closing tag </%s>", typed.Name.Local)
		case xml.CharData:
			if strings.TrimSpace(string(typed)) != "" {
				return xml.StartElement{}, fmt.Errorf("unexpected character data %q", strings.TrimSpace(string(typed)))
			}
		}
	}
}

func decodePlistValue(decoder *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		return decodePlistDict(decoder)
	case "array":
		return decodePlistArray(decoder)
	case "string", "date", "data":
		return decodePlistText(decoder, start.Name.Local)
	case "integer":
		raw, err := decodePlistText(decoder, "integer")
		if err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse plist <integer> %q: %w", raw, err)
		}
		return parsed, nil
	case "real":
		raw, err := decodePlistText(decoder, "real")
		if err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return nil, fmt.Errorf("parse plist <real> %q: %w", raw, err)
		}
		return parsed, nil
	case "true":
		if err := decodePlistEmpty(decoder, "true"); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := decodePlistEmpty(decoder, "false"); err != nil {
			return nil, err
		}
		return false, nil
	default:
		return nil, fmt.Errorf("unsupported plist element <%s>", start.Name.Local)
	}
}

func decodePlistDict(decoder *xml.Decoder) (map[string]any, error) {
	result := make(map[string]any)
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read plist <dict>: %w", err)
		}
		switch typed := token.(type) {
		case xml.EndElement:
			if typed.Name.Local != "dict" {
				return nil, fmt.Errorf("unexpected closing tag </%s> inside <dict>", typed.Name.Local)
			}
			return result, nil
		case xml.StartElement:
			if typed.Name.Local != "key" {
				return nil, fmt.Errorf("expected <key> inside <dict>, got <%s>", typed.Name.Local)
			}
			keyName, err := decodePlistText(decoder, "key")
			if err != nil {
				return nil, err
			}
			if _, exists := result[keyName]; exists {
				return nil, fmt.Errorf("duplicate plist <dict> key %q", keyName)
			}
			valueStart, err := nextStartElement(decoder)
			if err != nil {
				return nil, fmt.Errorf("read value for plist key %q: %w", keyName, err)
			}
			value, err := decodePlistValue(decoder, valueStart)
			if err != nil {
				return nil, fmt.Errorf("decode value for plist key %q: %w", keyName, err)
			}
			result[keyName] = value
		case xml.CharData:
			if strings.TrimSpace(string(typed)) != "" {
				return nil, fmt.Errorf("unexpected character data %q inside <dict>", strings.TrimSpace(string(typed)))
			}
		}
	}
}

func decodePlistArray(decoder *xml.Decoder) ([]any, error) {
	result := make([]any, 0)
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read plist <array>: %w", err)
		}
		switch typed := token.(type) {
		case xml.EndElement:
			if typed.Name.Local != "array" {
				return nil, fmt.Errorf("unexpected closing tag </%s> inside <array>", typed.Name.Local)
			}
			return result, nil
		case xml.StartElement:
			value, err := decodePlistValue(decoder, typed)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		case xml.CharData:
			if strings.TrimSpace(string(typed)) != "" {
				return nil, fmt.Errorf("unexpected character data %q inside <array>", strings.TrimSpace(string(typed)))
			}
		}
	}
}

func decodePlistText(decoder *xml.Decoder, tagName string) (string, error) {
	var builder strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", fmt.Errorf("read plist <%s>: %w", tagName, err)
		}
		switch typed := token.(type) {
		case xml.CharData:
			builder.Write(typed)
		case xml.EndElement:
			if typed.Name.Local != tagName {
				return "", fmt.Errorf("expected </%s>, got </%s>", tagName, typed.Name.Local)
			}
			return builder.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("unexpected nested element <%s> inside <%s>", typed.Name.Local, tagName)
		}
	}
}

func decodePlistEmpty(decoder *xml.Decoder, tagName string) error {
	for {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read plist <%s/>: %w", tagName, err)
		}
		switch typed := token.(type) {
		case xml.EndElement:
			if typed.Name.Local != tagName {
				return fmt.Errorf("expected </%s>, got </%s>", tagName, typed.Name.Local)
			}
			return nil
		case xml.StartElement:
			return fmt.Errorf("unexpected nested element <%s> inside <%s/>", typed.Name.Local, tagName)
		case xml.CharData:
			if strings.TrimSpace(string(typed)) != "" {
				return fmt.Errorf("unexpected content inside <%s/>", tagName)
			}
		}
	}
}
