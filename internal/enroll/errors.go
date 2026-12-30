package enroll

// The codes of errors are part of the interface of the library (DESIGN 13.9).
const (
	codeName        = "name"
	codeKey         = "key"
	codeFormat      = "format"
	codeVersion     = "version"
	codeOtherDevice = "other_device"
	codeOtherCA     = "other_ca"
	codeCA          = "ca"
	codeInternal    = "internal"

	codeNotEncrypted   = "not_encrypted"
	codePasswordNeeded = "password_needed"
	codePasswordWrong  = "password_wrong"
)

// Error is the only type of error of this package. Text never contains input: a request, a
// reply and the certificates in it can come from an attacker, and a state is secret.
type Error struct{ Code, Text string }

// Error returns the text without the code.
func (e *Error) Error() string { return e.Text }

// fail must only be called with constant texts. In particular, errors of other packages
// must not be passed on, because those of Nebula quote names from certificates.
func fail(code, text string) error {
	return &Error{Code: code, Text: text}
}
