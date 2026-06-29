package privilege

import (
	"context"
	"os"
	"path/filepath"

	"github.com/bishopfox/sliver/client/console"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
)

// VMExecuteBofCmd - Send a COFF BOF file to the beacon for in-process execution.
func VMExecuteBofCmd(cmd *cobra.Command, con *console.SliverClient, args []string) {
	_, beacon := con.ActiveTarget.GetInteractive()
	if beacon == nil {
		con.PrintErrorf("vm-execute-bof requires a beacon (not a session)\n")
		return
	}

	filePath, _ := cmd.Flags().GetString("file")
	if filePath == "" {
		con.PrintErrorf("Usage: vm-execute-bof --file <path-to-bof.o>\n")
		return
	}

	lootDir, _ := cmd.Flags().GetString("loot-dir")
	if lootDir == "" {
		home, _ := os.UserHomeDir()
		lootDir = filepath.Join(home, "SamSec", "loot")
	}

	bofBytes, err := os.ReadFile(filePath)
	if err != nil {
		con.PrintErrorf("Cannot read BOF file: %s\n", err)
		return
	}

	if len(bofBytes) < 2 || bofBytes[0] != 0x64 || bofBytes[1] != 0x86 {
		con.PrintWarnf("File does not start with AMD64 COFF magic (0x64 0x86) — may not be a valid BOF\n")
	}

	ctrl := make(chan bool)
	con.SpinUntil("Tasking beacon: execute BOF...", ctrl)

	result, err := con.Rpc.Task(context.Background(), &sliverpb.TaskReq{
		Request: con.ActiveTarget.Request(cmd),
		Data:    bofBytes,
	})
	ctrl <- true
	<-ctrl

	if err != nil {
		con.PrintErrorf("%s\n", err)
		return
	}

	if result.Response != nil && result.Response.Async {
		con.AddBeaconCallback(result.Response.TaskID, func(task *clientpb.BeaconTask) {
			resp := &sliverpb.Task{}
			if proto.Unmarshal(task.Response, resp) == nil && resp.Response != nil {
				output := resp.Response.GetErr()
				if output != "" {
					con.PrintInfof("BOF output:\n%s\n", output)
					saveLoot(output, lootDir, con)
				} else {
					con.PrintInfof("BOF completed (no output)\n")
				}
			} else {
				con.PrintErrorf("Failed to decode BOF response\n")
			}
		})
		con.PrintAsyncResponse(result.Response)
	} else {
		con.PrintInfof("BOF task sent\n")
	}
}
