package compliance

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/jusso-dev/sliprail/internal/config"
)

// Framework is one way to present the evidence. The evidence belongs to ISM controls, whichever framework is
// chosen, so what a framework is called and how its result is given changes only in this file.
type Framework struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Subject        string `json:"subject"`         // what the result is about
	Heading        string `json:"heading"`         // over the requirements
	RelatedHeading string `json:"related_heading"` // over the other controls
	NoticeTitle    string `json:"notice_title"`
	Notice         string `json:"notice"`

	levels string // the edition of the maturity levels, or empty for a framework without them
}

const relatedAssurance = "CPS 234 and APP 11"

var frameworks = []Framework{
	{
		ID:             config.FrameworkEssentialEight,
		Name:           "Essential Eight",
		Subject:        "Restrict administrative privileges",
		Heading:        "Essential Eight: restrict administrative privileges",
		RelatedHeading: "Related controls in the ISM, " + relatedAssurance,
		NoticeTitle:    "The Essential Eight is being replaced.",
		// A result on its own would suggest that maturity levels are still current.
		Notice: "ASD published ASD Essentials in October 2026 to replace the Essential Eight. It has no maturity levels, " +
			"and the ISM stopped listing them in December 2026. The levels here come from the September 2026 ISM, the last to list them. " +
			"Ask your assessor which framework applies to you.",
		levels: "November 2023",
	},
	{
		ID:             config.FrameworkASDEssentials,
		Name:           "ASD Essentials",
		Subject:        "Privileged access",
		Heading:        "ASD Essentials: ISM controls for privileged access",
		RelatedHeading: relatedAssurance,
		NoticeTitle:    "This is not a result for ASD Essentials.",
		// ASD's numbers for principles and actions are not in the ISM release, so Sliprail does not guess them.
		Notice: "ASD Essentials is made up of principles and actions, and has no maturity levels. " +
			"This report gives Sliprail's evidence for each ISM control, for you or your assessor to match to the actions.",
	},
}

// FrameworkByID finds a framework. An empty ID means the Essential Eight.
func FrameworkByID(id string) (Framework, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		id = config.FrameworkEssentialEight
	}
	i := slices.IndexFunc(frameworks, func(f Framework) bool { return f.ID == id })
	if i < 0 {
		return Framework{}, false
	}
	return frameworks[i], true
}

// source says where the requirements come from.
func (f Framework) source() string {
	if f.levels != "" {
		return fmt.Sprintf("Requirements from the %s maturity model (%s) and ISM %s.", f.Name, f.levels, ISMVersion())
	}
	return fmt.Sprintf("Requirements from ISM %s.", ISMVersion())
}

// arrange splits the assessed controls into the framework's own requirements and the related ones. Without maturity
// levels nothing sets the Essential Eight's controls apart, so all ISM controls are in one list, in order of number.
func (f Framework) arrange(e8, related []ControlAssessment) (requirements, other []ControlAssessment) {
	if f.levels != "" {
		return e8, related
	}
	for _, c := range slices.Concat(e8, related) {
		if c.Framework == frameworkAssurance {
			other = append(other, c)
			continue
		}
		c.Framework, c.MaturityLevel, c.level = frameworkISM, "", 0
		requirements = append(requirements, c)
	}
	slices.SortFunc(requirements, func(a, b ControlAssessment) int { return strings.Compare(a.ControlID, b.ControlID) })
	return requirements, other
}

// result states the outcome, and never more than Sliprail can see. The level is nil for a framework without levels.
func (f Framework) result(requirements []ControlAssessment) (level *int, headline, summary string) {
	if f.levels != "" {
		n, summary := computeMaturity(requirements)
		headline = "Maturity Level 1 not yet met"
		if n > 0 {
			headline = fmt.Sprintf("Met up to Maturity Level %d", n)
		}
		return &n, headline, summary
	}
	assessed, metCount := 0, 0
	for _, c := range requirements {
		if c.Status != StatusExternal {
			assessed++
		}
		if c.Status == StatusMet {
			metCount++
		}
	}
	return nil, fmt.Sprintf("%d of %d met", metCount, assessed), fmt.Sprintf(
		"Sliprail can assess %d of these ISM controls. A further %d sit outside Sliprail and need their own evidence.",
		assessed, len(requirements)-assessed)
}

// References are an organisation's own numbers for the controls: actions of ASD Essentials, or entries in its risk
// or GRC system. The key is the ISM control.
type References map[string][]string

const (
	maxReferenceLength = 80
	maxReferencesBytes = 1 << 20
)

// LoadReferences reads a CSV file with an ISM control and a reference on each line. A control may be on several
// lines. An empty path means that there are none.
func LoadReferences(path string) (References, error) {
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxReferencesBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxReferencesBytes {
		return nil, fmt.Errorf("%s is larger than 1 MB", path)
	}
	refs, err := parseReferences(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return refs, nil
}

func parseReferences(raw []byte) (References, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff")))) // Excel starts a CSV file with this mark
	r.Comment = '#'
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	refs := References{}
	for first := true; ; first = false {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			return refs, nil
		}
		if err != nil {
			return nil, err
		}
		line, _ := r.FieldPos(0)
		if len(row) < 2 {
			return nil, fmt.Errorf("line %d needs an ISM control and a reference, with a comma between them", line)
		}
		id, ref := strings.ToUpper(strings.TrimSpace(row[0])), strings.TrimSpace(row[1])
		if first && !strings.ContainsAny(id, "0123456789") {
			continue // column names
		}
		if !reported(id) {
			return nil, fmt.Errorf("line %d: %q is not an ISM control in the report", line, row[0])
		}
		switch {
		case ref == "": // a list that is only partly filled in
		case len(ref) > maxReferenceLength:
			return nil, fmt.Errorf("line %d: the reference is longer than %d characters", line, maxReferenceLength)
		case !slices.Contains(refs[id], ref):
			refs[id] = append(refs[id], ref)
		}
	}
}

func reported(id string) bool {
	is := func(c controlSpec) bool { return c.id == id }
	return slices.ContainsFunc(essentialEightControls, is) || slices.ContainsFunc(relatedISMControls, is)
}

func (r References) add(controls []ControlAssessment) {
	for i := range controls {
		controls[i].Reference = strings.Join(r[controls[i].ControlID], ", ")
	}
}
