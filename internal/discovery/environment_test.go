package discovery

import (
	"reflect"
	"runtime"
	"testing"
)

func TestNewGlobalExe(t *testing.T) {
	testCases := []struct {
		goos string
		exe  string
		kind MarkerKind
	}{
		{"linux", "/usr/bin/python3.12", MarkerKindSystemExe},
		{"linux", "/usr/local/bin/python3.12", MarkerKindSystemExe},
		{"linux", "/opt/python3.12/bin/python3.12", MarkerKindUserExe},
		{"linux", "/home/myuser/python-builds/py312/bin/python3.12", MarkerKindUserExe},
		{"windows", `C:\Users\erics\AppData\Local\Python\bin\python3.12`, MarkerKindUserExe},
		{"darwin", "/opt/python3.12/bin/python3.12", MarkerKindUserExe},
	}
	for _, tc := range testCases {
		if runtime.GOOS != tc.goos {
			continue
		}
		want := EnvMarker{Path: tc.exe, Kind: tc.kind}
		t.Run(tc.exe, func(t *testing.T) {
			marker := newGlobalExe(tc.exe, nil)
			if !reflect.DeepEqual(marker, want) {
				t.Logf("prefix: %s", getGlobalPrefix(tc.exe))
				t.Fatalf("\ngot:\n%s\nwant:\n%s", toJSON(marker), toJSON(want))
			}
		})
	}
}
