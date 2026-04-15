package catalog

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// SideEffect classifies what a tool does beyond returning data.
type SideEffect string

const (
	SideEffectRead      SideEffect = "read"
	SideEffectWrite     SideEffect = "write"
	SideEffectExternal  SideEffect = "external"
	SideEffectDangerous SideEffect = "dangerous"
)

// Risk is the operator-declared risk tier of a tool.
type Risk string

const (
	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"
)

// Classification is the sensitivity label of a data scope.
type Classification string

const (
	ClassPublic       Classification = "public"
	ClassInternal     Classification = "internal"
	ClassConfidential Classification = "confidential"
	ClassRestricted   Classification = "restricted"
)

// PIIExposure is the tool's declared maximum PII exposure.
type PIIExposure string

const (
	PIINone   PIIExposure = "none"
	PIILow    PIIExposure = "low"
	PIIMedium PIIExposure = "medium"
	PIIHigh   PIIExposure = "high"
)

// ArgType is the declared type of a tool argument.
type ArgType string

const (
	ArgString ArgType = "string"
	ArgInt    ArgType = "int"
	ArgBool   ArgType = "bool"
	ArgFloat  ArgType = "float"
	ArgEnum   ArgType = "enum"
)

// AttrType is the declared type of an identity attribute.
type AttrType string

const (
	AttrEnum   AttrType = "enum"
	AttrString AttrType = "string"
	AttrInt    AttrType = "int"
)

func (s *SideEffect) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch SideEffect(raw) {
	case SideEffectRead, SideEffectWrite, SideEffectExternal, SideEffectDangerous:
		*s = SideEffect(raw)
		return nil
	}
	return fmt.Errorf("%w: side_effect %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}

func (r *Risk) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch Risk(raw) {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical:
		*r = Risk(raw)
		return nil
	}
	return fmt.Errorf("%w: risk %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}

func (c *Classification) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch Classification(raw) {
	case ClassPublic, ClassInternal, ClassConfidential, ClassRestricted:
		*c = Classification(raw)
		return nil
	}
	return fmt.Errorf("%w: classification %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}

func (p *PIIExposure) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch PIIExposure(raw) {
	case PIINone, PIILow, PIIMedium, PIIHigh:
		*p = PIIExposure(raw)
		return nil
	}
	return fmt.Errorf("%w: pii_exposure %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}

func (a *ArgType) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch ArgType(raw) {
	case ArgString, ArgInt, ArgBool, ArgFloat, ArgEnum:
		*a = ArgType(raw)
		return nil
	}
	return fmt.Errorf("%w: arg type %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}

func (a *AttrType) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	switch AttrType(raw) {
	case AttrEnum, AttrString, AttrInt:
		*a = AttrType(raw)
		return nil
	}
	return fmt.Errorf("%w: attr type %q at line %d col %d", ErrInvalidEnum, raw, node.Line, node.Column)
}
