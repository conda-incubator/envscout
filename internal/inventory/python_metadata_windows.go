package inventory

import "os"

func openPythonMetadata(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
