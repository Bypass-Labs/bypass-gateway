//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	darwinRoutingBrokerPreferencesPath = "/Library/Preferences/SystemConfiguration/preferences.plist"
	darwinRoutingBrokerPlutilCommand   = "/usr/bin/plutil"
	darwinRoutingBrokerScutilCommand   = "/usr/sbin/scutil"
	darwinRoutingBrokerMutatorCommand  = "/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator"
	darwinRoutingBrokerCommandMaxBytes = 4 * 1024 * 1024
	darwinRoutingBrokerMutationSchema  = 1
)

type darwinRoutingBrokerCommandRunner interface {
	Run(context.Context, string, []string, []byte) ([]byte, error)
}

type darwinRoutingBrokerExecRunner struct{}

type darwinRoutingBrokerNativePACController struct {
	runner          darwinRoutingBrokerCommandRunner
	preferencesPath string
}

type darwinRoutingBrokerObservedService struct {
	id            string
	name          string
	urlPresent    bool
	url           string
	enablePresent bool
	enabled       bool
	manualEnabled bool
}

type darwinRoutingBrokerMutationService struct {
	ServiceID     string `json:"service_id"`
	ServiceName   string `json:"service_name"`
	URLPresent    bool   `json:"url_present"`
	URL           string `json:"url,omitempty"`
	EnablePresent bool   `json:"enable_present"`
	Enabled       bool   `json:"enabled"`
	ManualEnabled bool   `json:"manual_enabled"`
}

type darwinRoutingBrokerMutationDesired struct {
	URLPresent    bool   `json:"url_present"`
	URL           string `json:"url,omitempty"`
	EnablePresent bool   `json:"enable_present"`
	Enabled       bool   `json:"enabled"`
}

type darwinRoutingBrokerMutationRequest struct {
	SchemaVersion    int                                  `json:"schema_version"`
	ExpectedServices []darwinRoutingBrokerMutationService `json:"expected_services"`
	TargetServiceID  string                               `json:"target_service_id"`
	Desired          darwinRoutingBrokerMutationDesired   `json:"desired"`
}

func newDarwinRoutingBrokerNativePACController() *darwinRoutingBrokerNativePACController {
	return &darwinRoutingBrokerNativePACController{
		runner: darwinRoutingBrokerExecRunner{}, preferencesPath: darwinRoutingBrokerPreferencesPath,
	}
}

func (darwinRoutingBrokerExecRunner) Run(ctx context.Context, command string, arguments []string,
	standardInput []byte,
) ([]byte, error) {
	if command != darwinRoutingBrokerPlutilCommand && command != darwinNetworkSetupCommand &&
		command != darwinRoutingBrokerScutilCommand && command != darwinRoutingBrokerMutatorCommand {
		return nil, errors.New("routing broker refused a non-allowlisted executable")
	}
	if command == darwinRoutingBrokerMutatorCommand {
		if len(arguments) != 0 || len(standardInput) == 0 ||
			len(standardInput) > darwinRoutingBrokerCommandMaxBytes {
			return nil, errors.New("routing broker mutator invocation is invalid")
		}
		if err := validateDarwinRoutingBrokerMutatorExecutable(); err != nil {
			return nil, err
		}
	}
	stdout := &darwinRoutingBrokerBoundedBuffer{remaining: darwinRoutingBrokerCommandMaxBytes}
	stderr := &darwinRoutingBrokerBoundedBuffer{remaining: darwinRoutingBrokerCommandMaxBytes}
	process := exec.CommandContext(ctx, command, arguments...)
	process.Stdout = stdout
	process.Stderr = stderr
	if standardInput != nil {
		process.Stdin = bytes.NewReader(standardInput)
	}
	err := process.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s timed out: %w", filepath.Base(command), ctx.Err())
	}
	if stdout.truncated || stderr.truncated {
		return nil, fmt.Errorf("%s exceeded the bounded output limit", filepath.Base(command))
	}
	if err != nil {
		return nil, fmt.Errorf("%s failed: %w", filepath.Base(command), err)
	}
	return stdout.buffer.Bytes(), nil
}

type darwinRoutingBrokerBoundedBuffer struct {
	buffer    bytes.Buffer
	remaining int
	truncated bool
}

func (buffer *darwinRoutingBrokerBoundedBuffer) Write(payload []byte) (int, error) {
	original := len(payload)
	if len(payload) > buffer.remaining {
		payload = payload[:buffer.remaining]
		buffer.truncated = true
	}
	if len(payload) > 0 {
		_, _ = buffer.buffer.Write(payload)
		buffer.remaining -= len(payload)
	}
	return original, nil
}

func (controller *darwinRoutingBrokerNativePACController) Prepare(ctx context.Context,
	pacURL string,
) ([]darwinRoutingBrokerServiceSnapshot, error) {
	if err := controller.validate(); err != nil {
		return nil, err
	}
	canonical, err := canonicalDarwinRoutingBrokerPACURL(pacURL)
	if err != nil || canonical != pacURL {
		return nil, errors.New("routing broker PAC URL is invalid")
	}
	services, err := controller.inspect(ctx)
	if err != nil {
		return nil, err
	}
	snapshots := make([]darwinRoutingBrokerServiceSnapshot, 0, len(services))
	for _, service := range services {
		if service.manualEnabled {
			return nil, errors.New("routing broker refused an enabled foreign manual proxy")
		}
		if service.urlPresent && !sameDarwinRoutingBrokerPACEndpoint(service.url, pacURL) {
			return nil, errors.New("routing broker refused a foreign PAC URL")
		}
		// An enabled loopback PAC is not ownership evidence. Without an existing
		// durable broker journal, adopting it would snapshot it as enabled and a
		// later release/crash would faithfully preserve a dead localhost route.
		if service.enabled {
			return nil, errors.New("routing broker refused a pre-existing enabled PAC")
		}
		if service.enabled && (!service.urlPresent || service.url == "") {
			return nil, errors.New("routing broker refused an enabled PAC without a URL")
		}
		snapshots = append(snapshots, darwinRoutingBrokerServiceSnapshot{
			ServiceID:          service.id,
			ServiceName:        service.name,
			PriorURLPresent:    service.urlPresent,
			PriorURL:           service.url,
			PriorEnablePresent: service.enablePresent,
			PriorEnabled:       service.enabled,
		})
	}
	canonicalizeDarwinRoutingBrokerServices(snapshots)
	return snapshots, nil
}

func (controller *darwinRoutingBrokerNativePACController) Activate(ctx context.Context,
	journal darwinRoutingBrokerJournal,
) error {
	if err := controller.validateJournal(journal); err != nil {
		return err
	}
	for index, snapshot := range journal.Services {
		// Re-read the complete transaction immediately before each native write.
		// Earlier services must be exactly WCF-active and every later service must
		// still be the durable snapshot. This prevents a concurrent MDM/admin PAC
		// change on a later service from being overwritten by networksetup.
		current, err := controller.inspect(ctx)
		if err != nil {
			return err
		}
		if err := validateDarwinRoutingBrokerActivationProgress(current, journal, index); err != nil {
			return fmt.Errorf("routing broker activation precondition failed: %w", err)
		}
		service := findDarwinRoutingBrokerObservedService(current, snapshot.ServiceID)
		if service != nil && darwinRoutingBrokerServiceIsActive(*service, snapshot, journal.PACURL) {
			continue
		}
		desired := darwinRoutingBrokerMutationDesired{
			URLPresent: true, URL: journal.PACURL, EnablePresent: true, Enabled: true,
		}
		if err := controller.mutateServiceAtomically(ctx, current, snapshot.ServiceID, desired); err != nil {
			return fmt.Errorf("activate routing broker PAC: %w", err)
		}
		verified, err := controller.inspect(ctx)
		if err != nil {
			return err
		}
		if err := validateDarwinRoutingBrokerActivationProgress(verified, journal, index+1); err != nil {
			return fmt.Errorf("routing broker activation postcondition failed: %w", err)
		}
	}
	return controller.VerifyActive(ctx, journal)
}

func (controller *darwinRoutingBrokerNativePACController) VerifyActive(ctx context.Context,
	journal darwinRoutingBrokerJournal,
) error {
	if err := controller.validateJournal(journal); err != nil {
		return err
	}
	current, err := controller.inspect(ctx)
	if err != nil {
		return err
	}
	if len(current) != len(journal.Services) {
		return errors.New("active network service set changed while routing lease was held")
	}
	for _, snapshot := range journal.Services {
		service := findDarwinRoutingBrokerObservedService(current, snapshot.ServiceID)
		if service == nil || service.name != snapshot.ServiceName || service.manualEnabled ||
			!service.urlPresent || service.url != journal.PACURL || !service.enablePresent || !service.enabled {
			return errors.New("routing broker PAC is no longer exact and complete")
		}
	}
	return nil
}

func (controller *darwinRoutingBrokerNativePACController) Restore(ctx context.Context,
	journal darwinRoutingBrokerJournal,
) error {
	if err := controller.validateJournal(journal); err != nil {
		return err
	}
	var restoreErrs []error
	current, err := controller.inspect(ctx)
	if err != nil {
		return err
	}
	for _, service := range current {
		if findDarwinRoutingBrokerSnapshot(journal.Services, service.id) == nil &&
			service.urlPresent && service.url == journal.PACURL {
			restoreErrs = append(restoreErrs,
				fmt.Errorf("routing broker cannot restore unsnapshotted service %q using its PAC", service.name))
		}
	}
	// Restore every independently safe service. A removed/inactive/foreign
	// service remains an error (and therefore keeps restore_pending durable), but
	// cannot strand WCF routing on the other services.
	for _, snapshot := range journal.Services {
		if err := controller.restoreService(ctx, journal.PACURL, snapshot); err != nil {
			restoreErrs = append(restoreErrs,
				fmt.Errorf("restore routing broker service %q: %w", snapshot.ServiceName, err))
		}
	}
	verified, err := controller.inspect(ctx)
	if err != nil {
		return errors.Join(errors.Join(restoreErrs...), err)
	}
	for _, service := range verified {
		if findDarwinRoutingBrokerSnapshot(journal.Services, service.id) == nil &&
			service.urlPresent && service.url == journal.PACURL {
			restoreErrs = append(restoreErrs,
				fmt.Errorf("routing broker cannot finish recovery while unsnapshotted service %q uses its PAC", service.name))
		}
	}
	for _, snapshot := range journal.Services {
		service := findDarwinRoutingBrokerObservedService(verified, snapshot.ServiceID)
		if service == nil || service.name != snapshot.ServiceName || service.manualEnabled ||
			!darwinRoutingBrokerSnapshotMatches(*service, snapshot) {
			restoreErrs = append(restoreErrs,
				fmt.Errorf("routing broker did not restore exact prior PAC state for %q", snapshot.ServiceName))
		}
	}
	return errors.Join(restoreErrs...)
}

func (controller *darwinRoutingBrokerNativePACController) restoreService(ctx context.Context,
	pacURL string, snapshot darwinRoutingBrokerServiceSnapshot,
) error {
	if snapshot.PriorURLPresent && !sameDarwinRoutingBrokerPACEndpoint(snapshot.PriorURL, pacURL) {
		return errors.New("routing broker snapshot contains a foreign prior PAC")
	}
	current, err := controller.inspect(ctx)
	if err != nil {
		return err
	}
	service := findDarwinRoutingBrokerObservedService(current, snapshot.ServiceID)
	if service == nil || service.name != snapshot.ServiceName {
		return errors.New("network service was removed, made inactive, or renamed")
	}
	if service.manualEnabled {
		return errors.New("routing broker refused a foreign manual proxy during restore")
	}
	if darwinRoutingBrokerSnapshotMatches(*service, snapshot) {
		return nil
	}
	if err := validateDarwinRoutingBrokerRestoreCandidate(*service, pacURL); err != nil {
		return err
	}
	desired := darwinRoutingBrokerMutationDesired{
		URLPresent: snapshot.PriorURLPresent, URL: snapshot.PriorURL,
		EnablePresent: snapshot.PriorEnablePresent, Enabled: snapshot.PriorEnabled,
	}
	if err := controller.mutateServiceAtomically(ctx, current, snapshot.ServiceID, desired); err != nil {
		return err
	}
	verified, err := controller.inspect(ctx)
	if err != nil {
		return err
	}
	service = findDarwinRoutingBrokerObservedService(verified, snapshot.ServiceID)
	if service == nil || service.name != snapshot.ServiceName {
		return errors.New("network service changed after atomic PAC restore")
	}
	if !darwinRoutingBrokerSnapshotMatches(*service, snapshot) {
		return errors.New("routing broker did not restore the exact service PAC snapshot")
	}
	return nil
}

func (controller *darwinRoutingBrokerNativePACController) mutateServiceAtomically(
	ctx context.Context,
	current []darwinRoutingBrokerObservedService,
	targetServiceID string,
	desired darwinRoutingBrokerMutationDesired,
) error {
	request := darwinRoutingBrokerMutationRequest{
		SchemaVersion:    darwinRoutingBrokerMutationSchema,
		ExpectedServices: make([]darwinRoutingBrokerMutationService, 0, len(current)),
		TargetServiceID:  targetServiceID,
		Desired:          desired,
	}
	for _, service := range current {
		request.ExpectedServices = append(request.ExpectedServices, darwinRoutingBrokerMutationService{
			ServiceID: service.id, ServiceName: service.name,
			URLPresent: service.urlPresent, URL: service.url,
			EnablePresent: service.enablePresent, Enabled: service.enabled,
			ManualEnabled: service.manualEnabled,
		})
	}
	if err := validateDarwinRoutingBrokerMutationRequest(request); err != nil {
		return err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("encode routing broker atomic mutation: %w", err)
	}
	if _, err := controller.runner.Run(ctx, darwinRoutingBrokerMutatorCommand, nil, payload); err != nil {
		return fmt.Errorf("commit routing broker atomic mutation: %w", err)
	}
	return nil
}

func validateDarwinRoutingBrokerMutationRequest(request darwinRoutingBrokerMutationRequest) error {
	if request.SchemaVersion != darwinRoutingBrokerMutationSchema ||
		len(request.ExpectedServices) == 0 || len(request.ExpectedServices) > 128 ||
		!darwinRoutingBrokerServiceIDPattern.MatchString(request.TargetServiceID) {
		return errors.New("routing broker atomic mutation envelope is invalid")
	}
	previousID := ""
	targetFound := false
	seenNames := make(map[string]struct{}, len(request.ExpectedServices))
	for _, service := range request.ExpectedServices {
		if !darwinRoutingBrokerServiceIDPattern.MatchString(service.ServiceID) ||
			(previousID != "" && service.ServiceID <= previousID) || service.ServiceName == "" ||
			len(service.ServiceName) > 255 || service.ServiceName != strings.TrimSpace(service.ServiceName) ||
			containsDarwinControlCharacter(service.ServiceName) || strings.HasPrefix(service.ServiceName, "*") ||
			strings.HasPrefix(service.ServiceName, "-") || (!service.URLPresent && service.URL != "") ||
			len(service.URL) > 4096 || containsDarwinControlCharacter(service.URL) ||
			(!service.EnablePresent && service.Enabled) {
			return errors.New("routing broker atomic mutation expectation is invalid")
		}
		if _, duplicate := seenNames[service.ServiceName]; duplicate {
			return errors.New("routing broker atomic mutation has duplicate service names")
		}
		seenNames[service.ServiceName] = struct{}{}
		previousID = service.ServiceID
		targetFound = targetFound || service.ServiceID == request.TargetServiceID
	}
	if !targetFound || (!request.Desired.URLPresent && request.Desired.URL != "") ||
		(!request.Desired.EnablePresent && request.Desired.Enabled) ||
		(request.Desired.Enabled && !request.Desired.URLPresent) {
		return errors.New("routing broker atomic mutation target state is invalid")
	}
	if request.Desired.URLPresent {
		canonical, err := canonicalDarwinRoutingBrokerPACURL(request.Desired.URL)
		if err != nil || canonical != request.Desired.URL {
			return errors.New("routing broker atomic mutation desired PAC is invalid")
		}
	}
	return nil
}

func validateDarwinRoutingBrokerMutatorExecutable() error {
	for _, directory := range []string{
		"/Library", "/Library/Application Support", "/Library/Application Support/WebCook",
		"/Library/Application Support/WebCook/WCF Client",
	} {
		info, err := os.Lstat(directory)
		if err != nil {
			return fmt.Errorf("inspect routing broker mutator directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || darwinRoutingBrokerFileUID(info) != 0 ||
			info.Mode().Perm()&0o022 != 0 {
			return errors.New("routing broker mutator directory is not protected and root-owned")
		}
	}
	info, err := os.Lstat(darwinRoutingBrokerMutatorCommand)
	if err != nil {
		return fmt.Errorf("inspect routing broker atomic mutator: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		darwinRoutingBrokerFileUID(info) != 0 || info.Mode().Perm() != 0o700 {
		return errors.New("routing broker atomic mutator is not an exact root-only package executable")
	}
	return nil
}

func (controller *darwinRoutingBrokerNativePACController) removePACPreferenceKeys(ctx context.Context,
	serviceID string, keys []string,
) error {
	if !darwinRoutingBrokerServiceIDPattern.MatchString(serviceID) || len(keys) == 0 || len(keys) > 2 {
		return errors.New("routing broker refused an invalid preference removal")
	}
	commands := []string{"get /NetworkServices/" + serviceID + "/Proxies"}
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if key != "ProxyAutoConfigURLString" && key != "ProxyAutoConfigEnable" {
			return errors.New("routing broker refused a non-PAC preference removal")
		}
		if _, duplicate := seen[key]; duplicate {
			return errors.New("routing broker refused a duplicate preference removal")
		}
		seen[key] = struct{}{}
		commands = append(commands, "d.remove "+key)
	}
	commands = append(commands,
		"set /NetworkServices/"+serviceID+"/Proxies", "commit", "apply", "quit")
	input := []byte(strings.Join(commands, "\n") + "\n")
	if _, err := controller.runner.Run(ctx, darwinRoutingBrokerScutilCommand, []string{"--prefs"}, input); err != nil {
		return fmt.Errorf("remove routing broker PAC metadata: %w", err)
	}
	return nil
}

func (controller *darwinRoutingBrokerNativePACController) validate() error {
	if controller == nil || controller.runner == nil || controller.preferencesPath == "" ||
		!filepath.IsAbs(controller.preferencesPath) {
		return errors.New("routing broker PAC controller is incomplete")
	}
	return nil
}

func (controller *darwinRoutingBrokerNativePACController) validateJournal(
	journal darwinRoutingBrokerJournal,
) error {
	if err := controller.validate(); err != nil {
		return err
	}
	return validateDarwinRoutingBrokerJournal(journal)
}

func (controller *darwinRoutingBrokerNativePACController) inspect(ctx context.Context) (
	[]darwinRoutingBrokerObservedService, error,
) {
	if err := controller.validate(); err != nil {
		return nil, err
	}
	if controller.preferencesPath == darwinRoutingBrokerPreferencesPath {
		info, err := os.Lstat(controller.preferencesPath)
		if err != nil {
			return nil, fmt.Errorf("inspect SystemConfiguration preferences: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
			darwinRoutingBrokerFileUID(info) != 0 || info.Mode().Perm()&0o022 != 0 {
			return nil, errors.New("SystemConfiguration preferences path is not a protected root file")
		}
	}
	payload, err := controller.runner.Run(ctx, darwinRoutingBrokerPlutilCommand,
		[]string{"-convert", "json", "-o", "-", controller.preferencesPath}, nil)
	if err != nil {
		return nil, fmt.Errorf("read SystemConfiguration preferences: %w", err)
	}
	if len(payload) == 0 || len(payload) > darwinRoutingBrokerCommandMaxBytes {
		return nil, errors.New("SystemConfiguration preferences exceed the bounded size")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode SystemConfiguration preferences: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, fmt.Errorf("decode SystemConfiguration preferences: %w", err)
	}
	return parseDarwinRoutingBrokerPreferences(root)
}

func parseDarwinRoutingBrokerPreferences(root map[string]any) ([]darwinRoutingBrokerObservedService, error) {
	currentSet, ok := darwinRoutingBrokerJSONString(root["CurrentSet"])
	if !ok || !strings.HasPrefix(currentSet, "/Sets/") {
		return nil, errors.New("SystemConfiguration current set is invalid")
	}
	setID := strings.TrimPrefix(currentSet, "/Sets/")
	if !darwinRoutingBrokerServiceIDPattern.MatchString(setID) {
		return nil, errors.New("SystemConfiguration current set identifier is invalid")
	}
	sets, ok := darwinRoutingBrokerJSONObject(root["Sets"])
	if !ok {
		return nil, errors.New("SystemConfiguration sets dictionary is invalid")
	}
	set, ok := darwinRoutingBrokerJSONObject(sets[setID])
	if !ok {
		return nil, errors.New("SystemConfiguration current set is missing")
	}
	network, ok := darwinRoutingBrokerJSONObject(set["Network"])
	if !ok {
		return nil, errors.New("SystemConfiguration current network dictionary is invalid")
	}
	links, ok := darwinRoutingBrokerJSONObject(network["Service"])
	if !ok {
		return nil, errors.New("SystemConfiguration current service links are invalid")
	}
	allServices, ok := darwinRoutingBrokerJSONObject(root["NetworkServices"])
	if !ok {
		return nil, errors.New("SystemConfiguration network services dictionary is invalid")
	}
	services := make([]darwinRoutingBrokerObservedService, 0, len(links))
	seenNames := make(map[string]struct{}, len(links))
	for serviceID, rawLink := range links {
		if !darwinRoutingBrokerServiceIDPattern.MatchString(serviceID) {
			return nil, errors.New("SystemConfiguration service identifier is invalid")
		}
		link, ok := darwinRoutingBrokerJSONObject(rawLink)
		linkedPath, pathOK := darwinRoutingBrokerJSONString(link["__LINK__"])
		if !ok || !pathOK || linkedPath != "/NetworkServices/"+serviceID {
			return nil, errors.New("SystemConfiguration current service link is invalid")
		}
		serviceDictionary, ok := darwinRoutingBrokerJSONObject(allServices[serviceID])
		if !ok {
			return nil, errors.New("SystemConfiguration linked service is missing")
		}
		inactive, present, err := darwinRoutingBrokerJSONFlag(serviceDictionary["__INACTIVE__"])
		if err != nil {
			return nil, errors.New("SystemConfiguration service activity flag is invalid")
		}
		if present && inactive {
			continue
		}
		name, ok := darwinRoutingBrokerJSONString(serviceDictionary["UserDefinedName"])
		if !ok || name == "" || len(name) > 255 || name != strings.TrimSpace(name) ||
			containsDarwinControlCharacter(name) || strings.HasPrefix(name, "*") || strings.HasPrefix(name, "-") {
			return nil, errors.New("SystemConfiguration active service name is invalid")
		}
		if _, duplicate := seenNames[name]; duplicate {
			return nil, errors.New("SystemConfiguration contains duplicate active service names")
		}
		seenNames[name] = struct{}{}
		proxies := map[string]any{}
		if rawProxies, exists := serviceDictionary["Proxies"]; exists {
			proxies, ok = darwinRoutingBrokerJSONObject(rawProxies)
			if !ok {
				return nil, errors.New("SystemConfiguration service proxies dictionary is invalid")
			}
		}
		observed := darwinRoutingBrokerObservedService{id: serviceID, name: name}
		if rawURL, exists := proxies["ProxyAutoConfigURLString"]; exists {
			observed.url, ok = darwinRoutingBrokerJSONString(rawURL)
			if !ok || observed.url == "" || observed.url != strings.TrimSpace(observed.url) ||
				containsDarwinControlCharacter(observed.url) {
				return nil, errors.New("SystemConfiguration PAC URL value is invalid")
			}
			observed.urlPresent = true
		}
		if rawEnabled, exists := proxies["ProxyAutoConfigEnable"]; exists {
			observed.enabled, _, err = darwinRoutingBrokerJSONFlag(rawEnabled)
			if err != nil {
				return nil, errors.New("SystemConfiguration PAC enable value is invalid")
			}
			observed.enablePresent = true
		}
		for key, rawValue := range proxies {
			if key == "ProxyAutoConfigEnable" || !strings.HasSuffix(key, "Enable") {
				continue
			}
			enabled, _, err := darwinRoutingBrokerJSONFlag(rawValue)
			if err != nil {
				return nil, errors.New("SystemConfiguration proxy enable value is invalid")
			}
			observed.manualEnabled = observed.manualEnabled || enabled
		}
		services = append(services, observed)
	}
	if len(services) == 0 || len(services) > 128 {
		return nil, errors.New("SystemConfiguration active service count is outside the bounded range")
	}
	sort.Slice(services, func(left, right int) bool { return services[left].id < services[right].id })
	return services, nil
}

func validateDarwinRoutingBrokerActivationProgress(
	current []darwinRoutingBrokerObservedService,
	journal darwinRoutingBrokerJournal,
	activatedCount int,
) error {
	if activatedCount < 0 || activatedCount > len(journal.Services) ||
		len(current) != len(journal.Services) {
		return errors.New("active network service set changed during PAC activation")
	}
	for index, snapshot := range journal.Services {
		service := findDarwinRoutingBrokerObservedService(current, snapshot.ServiceID)
		if service == nil || service.name != snapshot.ServiceName || service.manualEnabled {
			return errors.New("network service identity or manual proxy changed during PAC activation")
		}
		if index < activatedCount {
			if !darwinRoutingBrokerServiceIsActive(*service, snapshot, journal.PACURL) {
				return errors.New("processed network service lost the exact WCF PAC during activation")
			}
			continue
		}
		if !darwinRoutingBrokerSnapshotMatches(*service, snapshot) {
			return errors.New("unprocessed network service PAC state changed during activation")
		}
	}
	return nil
}

func darwinRoutingBrokerServiceIsActive(service darwinRoutingBrokerObservedService,
	snapshot darwinRoutingBrokerServiceSnapshot, pacURL string,
) bool {
	return service.id == snapshot.ServiceID && service.name == snapshot.ServiceName &&
		!service.manualEnabled && service.urlPresent && service.url == pacURL &&
		service.enablePresent && service.enabled
}

func validateDarwinRoutingBrokerRestoreCandidate(service darwinRoutingBrokerObservedService,
	pacURL string,
) error {
	if service.manualEnabled {
		return errors.New("routing broker refused to overwrite a newly enabled manual proxy")
	}
	if service.urlPresent && service.url != pacURL {
		return errors.New("routing broker refused to overwrite a foreign PAC URL during restore")
	}
	return nil
}

func darwinRoutingBrokerSnapshotMatches(service darwinRoutingBrokerObservedService,
	snapshot darwinRoutingBrokerServiceSnapshot,
) bool {
	return service.urlPresent == snapshot.PriorURLPresent && service.url == snapshot.PriorURL &&
		service.enablePresent == snapshot.PriorEnablePresent && service.enabled == snapshot.PriorEnabled
}

func findDarwinRoutingBrokerObservedService(services []darwinRoutingBrokerObservedService,
	serviceID string,
) *darwinRoutingBrokerObservedService {
	for index := range services {
		if services[index].id == serviceID {
			return &services[index]
		}
	}
	return nil
}

func findDarwinRoutingBrokerSnapshot(services []darwinRoutingBrokerServiceSnapshot,
	serviceID string,
) *darwinRoutingBrokerServiceSnapshot {
	for index := range services {
		if services[index].ServiceID == serviceID {
			return &services[index]
		}
	}
	return nil
}

func darwinRoutingBrokerJSONObject(value any) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	return object, ok
}

func darwinRoutingBrokerJSONString(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok
}

func darwinRoutingBrokerJSONFlag(value any) (bool, bool, error) {
	if value == nil {
		return false, false, nil
	}
	switch typed := value.(type) {
	case bool:
		return typed, true, nil
	case json.Number:
		if typed.String() == "0" {
			return false, true, nil
		}
		if typed.String() == "1" {
			return true, true, nil
		}
	}
	return false, true, errors.New("flag must be a canonical boolean or zero/one integer")
}

var _ io.Writer = (*darwinRoutingBrokerBoundedBuffer)(nil)
