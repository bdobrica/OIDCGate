// releasecmd creates and verifies the deterministic CycloneDX SBOM used by the
// release workflow. It is internal tooling, not a shipped OIDCGate command.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
)

type module struct {
	Path, Version string
	Main          bool
	Replace       *module
}
type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}
type bom struct {
	Format     string      `json:"bomFormat"`
	Spec       string      `json:"specVersion"`
	Version    int         `json:"version"`
	Serial     string      `json:"serialNumber"`
	Components []component `json:"components"`
}

func main() {
	verify := flag.String("verify", "", "verify an existing SBOM")
	output := flag.String("output", "oidcgate.cdx.json", "output path")
	flag.Parse()
	if *verify != "" {
		must(verifyFile(*verify))
		return
	}
	modules, err := listModules()
	must(err)
	items := make([]component, 0, len(modules))
	for _, value := range modules {
		if value.Replace != nil {
			value = *value.Replace
		}
		version := value.Version
		if value.Main {
			version = "devel"
		}
		item := component{Type: "library", Name: value.Path, Version: version}
		if !value.Main && version != "" {
			item.PURL = "pkg:golang/" + value.Path + "@" + version
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	digest := sha256.Sum256([]byte(fmt.Sprint(items)))
	rawID := hex.EncodeToString(digest[:16])
	serial := "urn:uuid:" + rawID[0:8] + "-" + rawID[8:12] + "-" + rawID[12:16] + "-" + rawID[16:20] + "-" + rawID[20:32]
	document := bom{Format: "CycloneDX", Spec: "1.5", Version: 1, Serial: serial, Components: items}
	data, err := json.MarshalIndent(document, "", "  ")
	must(err)
	data = append(data, '\n')
	must(os.WriteFile(*output, data, 0o644))
}

func listModules() ([]module, error) {
	command := exec.Command("go", "list", "-m", "-json", "all")
	pipe, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(pipe)
	var modules []module
	for {
		var value module
		err := decoder.Decode(&value)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		modules = append(modules, value)
	}
	return modules, command.Wait()
}

func verifyFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document bom
	if json.Unmarshal(data, &document) != nil || document.Format != "CycloneDX" || document.Spec != "1.5" || len(document.Components) == 0 {
		return fmt.Errorf("%s is not a populated CycloneDX 1.5 SBOM", path)
	}
	for _, item := range document.Components {
		if item.Name == "" || item.Type != "library" {
			return fmt.Errorf("%s contains an invalid component", path)
		}
	}
	return nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasecmd:", err)
		os.Exit(1)
	}
}
