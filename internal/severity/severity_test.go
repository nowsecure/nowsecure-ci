package severity

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	for i, name := range Names() {
		l, err := Parse(name)
		require.NoError(t, err)
		assert.Equal(t, Level(i), l)
		assert.Equal(t, name, l.String())
	}

	l, err := Parse("HIGH")
	require.NoError(t, err)
	assert.Equal(t, High, l)

	_, err = Parse("severe")
	require.ErrorContains(t, err, "info, low, medium, high, critical")
}

func TestOfRanksUnknownAsInfo(t *testing.T) {
	assert.Equal(t, Critical, Of("critical"))
	assert.Equal(t, Info, Of(""))
	assert.Equal(t, Info, Of("pass"))
	assert.Less(t, Of("medium"), Of("high"))
}
