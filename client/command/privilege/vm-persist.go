package privilege

import (
	"context"
	"strings"

	"github.com/spf13/cobra"

	"github.com/bishopfox/sliver/client/console"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

var persistMethods = map[string]int32{
	"registry":  0,
	"reg":       0,
	"task":      1,
	"scheduler": 1,
	"schtask":   1,
}

func parsePersistMethod(s string) (int32, bool) {
	m, ok := persistMethods[strings.ToLower(s)]
	return m, ok
}

// VMPersistInstallCmd - Install persistence on the beacon
func VMPersistInstallCmd(cmd *cobra.Command, con *console.SliverClient, args []string) {
	_, beacon := con.ActiveTarget.GetInteractive()
	if beacon == nil {
		con.PrintErrorf("vm-persist requires a beacon (not a session).\n")
		return
	}

	methodStr, _ := cmd.Flags().GetString("method")
	method, ok := parsePersistMethod(methodStr)
	if !ok {
		con.PrintErrorf("Unknown persistence method %q (use: registry, task)\n", methodStr)
		return
	}
	path, _ := cmd.Flags().GetString("path")

	ctrl := make(chan bool)
	con.SpinUntil("Tasking beacon: install persistence...", ctrl)

	result, err := con.Rpc.VMPersistInstall(context.Background(), &sliverpb.VMPersistInstallReq{
		Request: con.ActiveTarget.Request(cmd),
		Method:  method,
		Path:    path,
	})
	ctrl <- true
	<-ctrl
	if err != nil {
		con.PrintErrorf("%s\n", err)
		return
	}

	if result.Response != nil && result.Response.Async {
		con.AddBeaconCallback(result.Response.TaskID, func(task *clientpb.BeaconTask) {
			printVMResult("persist-install", task, con)
		})
		con.PrintAsyncResponse(result.Response)
	} else {
		con.PrintInfof("%s\n", result.Output)
	}
}

// VMPersistRemoveCmd - Remove persistence from the beacon
func VMPersistRemoveCmd(cmd *cobra.Command, con *console.SliverClient, args []string) {
	_, beacon := con.ActiveTarget.GetInteractive()
	if beacon == nil {
		con.PrintErrorf("vm-persist-remove requires a beacon (not a session).\n")
		return
	}

	methodStr, _ := cmd.Flags().GetString("method")
	method, ok := parsePersistMethod(methodStr)
	if !ok {
		con.PrintErrorf("Unknown persistence method %q (use: registry, task)\n", methodStr)
		return
	}

	ctrl := make(chan bool)
	con.SpinUntil("Tasking beacon: remove persistence...", ctrl)

	result, err := con.Rpc.VMPersistRemove(context.Background(), &sliverpb.VMPersistRemoveReq{
		Request: con.ActiveTarget.Request(cmd),
		Method:  method,
	})
	ctrl <- true
	<-ctrl
	if err != nil {
		con.PrintErrorf("%s\n", err)
		return
	}

	if result.Response != nil && result.Response.Async {
		con.AddBeaconCallback(result.Response.TaskID, func(task *clientpb.BeaconTask) {
			printVMResult("persist-remove", task, con)
		})
		con.PrintAsyncResponse(result.Response)
	} else {
		con.PrintInfof("%s\n", result.Output)
	}
}

// VMPersistCheckCmd - Check if persistence is installed on the beacon
func VMPersistCheckCmd(cmd *cobra.Command, con *console.SliverClient, args []string) {
	_, beacon := con.ActiveTarget.GetInteractive()
	if beacon == nil {
		con.PrintErrorf("vm-persist-check requires a beacon (not a session).\n")
		return
	}

	methodStr, _ := cmd.Flags().GetString("method")
	method, ok := parsePersistMethod(methodStr)
	if !ok {
		con.PrintErrorf("Unknown persistence method %q (use: registry, task)\n", methodStr)
		return
	}

	ctrl := make(chan bool)
	con.SpinUntil("Tasking beacon: check persistence...", ctrl)

	result, err := con.Rpc.VMPersistCheck(context.Background(), &sliverpb.VMPersistCheckReq{
		Request: con.ActiveTarget.Request(cmd),
		Method:  method,
	})
	ctrl <- true
	<-ctrl
	if err != nil {
		con.PrintErrorf("%s\n", err)
		return
	}

	if result.Response != nil && result.Response.Async {
		con.AddBeaconCallback(result.Response.TaskID, func(task *clientpb.BeaconTask) {
			printVMResult("persist-check", task, con)
		})
		con.PrintAsyncResponse(result.Response)
	} else {
		con.PrintInfof("%s\n", result.Output)
	}
}

// printVMResult - Print raw string output from a VACANT MONARCH beacon task
func printVMResult(name string, task *clientpb.BeaconTask, con *console.SliverClient) {
	output := strings.TrimRight(string(task.Response), "\x00\n")
	if strings.HasPrefix(output, "error:") {
		con.PrintErrorf("[%s] %s\n", name, output)
	} else {
		con.PrintInfof("[%s] %s\n", name, output)
	}
}
