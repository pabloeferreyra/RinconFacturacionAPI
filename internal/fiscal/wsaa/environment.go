package wsaa

type ARCAEnvironment string

const (
	ARCAEnvironmentSandbox    ARCAEnvironment = "sandbox"
	ARCAEnvironmentProduction ARCAEnvironment = "production"
)

func (e ARCAEnvironment) Valid() bool {
	switch e {
	case ARCAEnvironmentSandbox, ARCAEnvironmentProduction:
		return true
	default:
		return false
	}
}
