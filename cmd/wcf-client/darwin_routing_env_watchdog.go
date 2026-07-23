//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const (
	darwinRoutingEnvironmentWatchdogFlag      = "--darwin-routing-env-watchdog"
	darwinRoutingEnvironmentWatchdogReady     = byte('R')
	darwinRoutingEnvironmentWatchdogDisarm    = byte('D')
	darwinRoutingEnvironmentWatchdogPipeFD    = 3
	darwinRoutingEnvironmentWatchdogReadyFD   = 4
	darwinRoutingEnvironmentWatchdogStartWait = 5 * time.Second
)

type darwinRoutingEnvironmentWatchdog struct {
	lifetimeWriter *os.File
	process        *os.Process
	done           chan struct{}

	stateMu sync.Mutex
	err     error

	closeOnce sync.Once
}

func startDarwinRoutingEnvironmentWatchdog() (*darwinRoutingEnvironmentWatchdog, error) {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return nil, errors.New("macOS routing environment watchdog must run as the installation user")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve routing environment watchdog executable: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return nil, fmt.Errorf("resolve routing environment watchdog package path: %w", err)
	}
	if resolved != darwinRoutingBrokerInstalledExecutable {
		return nil, errors.New("routing environment watchdog is not the exact packaged executable")
	}
	if err := validateDarwinRoutingBrokerInstalledExecutable(resolved); err != nil {
		return nil, err
	}
	if _, exists, err := loadDarwinRoutingOwnership(); err != nil || !exists {
		if err == nil {
			err = errors.New("macOS routing environment ownership is unavailable")
		}
		return nil, err
	}
	lifetimeReader, lifetimeWriter, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create routing watchdog lifetime pipe: %w", err)
	}
	readyReader, readyWriter, err := os.Pipe()
	if err != nil {
		_ = lifetimeReader.Close()
		_ = lifetimeWriter.Close()
		return nil, fmt.Errorf("create routing watchdog readiness pipe: %w", err)
	}
	closeParentFiles := func() {
		_ = lifetimeReader.Close()
		_ = readyWriter.Close()
	}
	command := exec.Command(resolved, darwinRoutingEnvironmentWatchdogFlag)
	command.Args = []string{resolved, darwinRoutingEnvironmentWatchdogFlag}
	command.Env = []string{
		"HOME=" + filepath.Dir(configDir()),
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
	}
	command.ExtraFiles = []*os.File{lifetimeReader, readyWriter}
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	if err := command.Start(); err != nil {
		closeParentFiles()
		_ = lifetimeWriter.Close()
		_ = readyReader.Close()
		return nil, fmt.Errorf("start routing environment watchdog: %w", err)
	}
	closeParentFiles()
	watchdog := &darwinRoutingEnvironmentWatchdog{
		lifetimeWriter: lifetimeWriter,
		process:        command.Process,
		done:           make(chan struct{}),
	}
	go watchdog.waitForExit(command.Wait)
	_ = readyReader.SetReadDeadline(time.Now().Add(darwinRoutingEnvironmentWatchdogStartWait))
	var ready [1]byte
	_, readyErr := io.ReadFull(readyReader, ready[:])
	_ = readyReader.Close()
	if readyErr != nil || ready[0] != darwinRoutingEnvironmentWatchdogReady {
		_ = lifetimeWriter.Close()
		select {
		case <-watchdog.done:
		case <-time.After(darwinRoutingEnvironmentWatchdogStartWait):
			_ = command.Process.Kill()
		}
		if readyErr == nil {
			readyErr = errors.New("routing environment watchdog readiness byte is invalid")
		}
		return nil, fmt.Errorf("start routing environment watchdog: %w", readyErr)
	}
	return watchdog, nil
}

func (watchdog *darwinRoutingEnvironmentWatchdog) waitForExit(wait func() error) {
	waitErr := wait()
	watchdog.stateMu.Lock()
	watchdog.err = waitErr
	watchdog.stateMu.Unlock()
	close(watchdog.done)
}

func runDarwinRoutingEnvironmentWatchdog() error {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return errors.New("routing environment watchdog refuses root")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil || resolved != darwinRoutingBrokerInstalledExecutable {
		return errors.New("routing environment watchdog executable is not package-owned")
	}
	if err := validateDarwinRoutingBrokerInstalledExecutable(resolved); err != nil {
		return err
	}
	if _, exists, err := loadDarwinRoutingOwnership(); err != nil || !exists {
		if err == nil {
			err = errors.New("routing environment ownership is unavailable")
		}
		return err
	}
	lifetime := os.NewFile(darwinRoutingEnvironmentWatchdogPipeFD, "wcf-routing-lifetime")
	ready := os.NewFile(darwinRoutingEnvironmentWatchdogReadyFD, "wcf-routing-ready")
	if lifetime == nil || ready == nil {
		return errors.New("routing environment watchdog inherited pipes are unavailable")
	}
	defer lifetime.Close()
	if _, err := ready.Write([]byte{darwinRoutingEnvironmentWatchdogReady}); err != nil {
		_ = ready.Close()
		return fmt.Errorf("signal routing environment watchdog readiness: %w", err)
	}
	if err := ready.Close(); err != nil {
		return fmt.Errorf("close routing environment watchdog readiness pipe: %w", err)
	}
	disarmed, err := darwinRoutingEnvironmentWatchdogWasDisarmed(lifetime)
	if err == nil && disarmed {
		return nil
	}
	var cleanupErr error
	for attempt := 0; attempt < 10; attempt++ {
		cleanupErr = cleanupDarwinRoutingEnvironmentAfterLeaseLoss()
		if cleanupErr == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	return cleanupErr
}

func darwinRoutingEnvironmentWatchdogWasDisarmed(reader io.Reader) (bool, error) {
	var action [1]byte
	read, err := io.ReadFull(reader, action[:])
	if errors.Is(err, io.EOF) && read == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if action[0] != darwinRoutingEnvironmentWatchdogDisarm {
		return false, errors.New("routing environment watchdog received an invalid action")
	}
	var trailing [1]byte
	read, err = reader.Read(trailing[:])
	if read != 0 || !errors.Is(err, io.EOF) {
		return false, errors.New("routing environment watchdog disarm has trailing data")
	}
	return true, nil
}

func cleanupDarwinRoutingEnvironmentAfterLeaseLoss() error {
	ownership, exists, err := loadDarwinRoutingOwnership()
	if err != nil {
		return fmt.Errorf("read routing environment ownership after lease loss: %w", err)
	}
	if !exists {
		return nil
	}
	var cleanupErrs []error
	for _, name := range darwinEnvironmentNames {
		current, err := getDarwinEnvironment(name)
		if err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("read owned launchd variable %s: %w", name, err))
			continue
		}
		if current == "" || !darwinOwnershipMatches(&ownership, name, current) {
			continue
		}
		if err := unsetDarwinEnvironment(name); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("clear owned launchd variable %s: %w", name, err))
			continue
		}
		remaining, err := getDarwinEnvironment(name)
		if err != nil || remaining != "" {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("verify owned launchd variable %s cleanup", name))
		}
	}
	if err := errors.Join(cleanupErrs...); err != nil {
		return err
	}
	return removeDarwinRoutingOwnership()
}

func (watchdog *darwinRoutingEnvironmentWatchdog) TriggerCleanup(ctx context.Context) error {
	return watchdog.finish(ctx, false)
}

func (watchdog *darwinRoutingEnvironmentWatchdog) Done() <-chan struct{} {
	if watchdog == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return watchdog.done
}

func (watchdog *darwinRoutingEnvironmentWatchdog) Err() error {
	if watchdog == nil {
		return errors.New("routing environment watchdog is nil")
	}
	watchdog.stateMu.Lock()
	defer watchdog.stateMu.Unlock()
	return watchdog.err
}

func (watchdog *darwinRoutingEnvironmentWatchdog) Disarm(ctx context.Context) error {
	return watchdog.finish(ctx, true)
}

func (watchdog *darwinRoutingEnvironmentWatchdog) Terminate() error {
	if watchdog == nil {
		return nil
	}
	_ = watchdog.lifetimeWriter.Close()
	select {
	case <-watchdog.done:
		return nil
	default:
	}
	if err := watchdog.process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("kill routing environment watchdog: %w", err)
	}
	<-watchdog.done
	return nil
}

func (watchdog *darwinRoutingEnvironmentWatchdog) finish(ctx context.Context, disarm bool) error {
	if watchdog == nil {
		return nil
	}
	var signalErr error
	watchdog.closeOnce.Do(func() {
		if disarm {
			if _, err := watchdog.lifetimeWriter.Write([]byte{darwinRoutingEnvironmentWatchdogDisarm}); err != nil {
				signalErr = err
			}
		}
		if err := watchdog.lifetimeWriter.Close(); signalErr == nil {
			signalErr = err
		}
	})
	select {
	case <-watchdog.done:
		return errors.Join(signalErr, watchdog.Err())
	case <-ctx.Done():
		return errors.Join(signalErr, ctx.Err())
	}
}
