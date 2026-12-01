package templates

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func confirmationNameInput(t *testing.T, body string) map[string]string {
	t.Helper()
	document, err := html.Parse(strings.NewReader(body))
	require.NoError(t, err)
	var matches []map[string]string
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" {
			attrs := make(map[string]string)
			for _, a := range n.Attr {
				attrs[a.Key] = a.Val
			}
			if attrs["name"] == "given_name" {
				matches = append(matches, attrs)
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	require.Len(t, matches, 1)
	return matches[0]
}

func TestConfirmationEscapesReportedAndSelectedNames(t *testing.T) {
	selected := `" autofocus onfocus=bad`
	body := RegisterConfirm(RegisterConfirmInfo{Hostname: `<script>host</script>`, GivenName: selected, CSRFToken: `<csrf>`, FormAction: "/register/confirm/test"}).Render()
	require.NotContains(t, body, "<script>host</script>")
	require.Contains(t, body, "&lt;script&gt;host&lt;/script&gt;")
	input := confirmationNameInput(t, body)
	require.Equal(t, selected, input["value"])
	require.NotContains(t, input, "autofocus")
	require.NotContains(t, input, "onfocus")
	require.Contains(t, input, "required")
	require.Equal(t, "63", input["maxlength"])
}

func TestExistingConfirmationNameIsReadonly(t *testing.T) {
	body := RegisterConfirm(RegisterConfirmInfo{Hostname: "localhost", GivenName: "existing-tablet", ExistingNode: true}).Render()
	input := confirmationNameInput(t, body)
	require.Equal(t, "existing-tablet", input["value"])
	require.Contains(t, input, "readonly")
	require.Contains(t, body, "keeps its existing network name")
	require.Contains(t, body, "localhost")
}
