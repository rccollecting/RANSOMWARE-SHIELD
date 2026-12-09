//go:build windows

package scm

import (
	"context"

	"golang.org/x/sys/windows"
)

// QueryService reads a service state with SC_MANAGER_CONNECT and
// SERVICE_QUERY_STATUS only, so it works unelevated and changes nothing.
func QueryService(_ context.Context, name string) (State, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return Unknown, err
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return Unknown, err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return Unknown, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return Unknown, err
	}
	if st.CurrentState == windows.SERVICE_STOPPED {
		return Stopped, nil
	}
	return Running, nil
}
