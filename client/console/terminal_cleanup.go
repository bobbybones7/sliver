package console

import "os"

const disableTerminalInputModes = "" +
	"\x1b[?9l" + // X10 mouse reporting
	"\x1b[?1000l" + // VT200 mouse reporting
	"\x1b[?1001l" + // highlight mouse reporting
	"\x1b[?1002l" + // button-event mouse reporting
	"\x1b[?1003l" + // all-motion mouse reporting
	"\x1b[?1004l" + // focus reporting
	"\x1b[?1005l" + // UTF-8 mouse mode
	"\x1b[?1006l" + // SGR mouse mode
	"\x1b[?1015l" // urxvt mouse mode

func resetTerminalInputModes() {
	if os.Stdout == nil {
		return
	}
	_, _ = os.Stdout.WriteString(disableTerminalInputModes)
}

func ResetTerminalInputModes() {
	resetTerminalInputModes()
}
