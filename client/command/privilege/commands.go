package privilege

import (
	"github.com/rsteube/carapace"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bishopfox/sliver/client/command/filesystem"
	"github.com/bishopfox/sliver/client/command/flags"
	"github.com/bishopfox/sliver/client/command/help"
	"github.com/bishopfox/sliver/client/console"
	consts "github.com/bishopfox/sliver/client/constants"
)

// Commands returns the “ command and its subcommands.
func Commands(con *console.SliverClient) []*cobra.Command {
	runAsCmd := &cobra.Command{
		Use:   consts.RunAsStr,
		Short: "Run a new process in the context of the designated user (Windows Only)",
		Long:  help.GetHelpFor([]string{consts.RunAsStr}),
		Run: func(cmd *cobra.Command, args []string) {
			RunAsCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
	}
	flags.Bind("", false, runAsCmd, func(f *pflag.FlagSet) {
		f.StringP("username", "u", "", "user to impersonate")
		f.StringP("process", "p", "", "process to start")
		f.StringP("args", "a", "", "arguments for the process")
		f.StringP("domain", "d", "", "domain of the user")
		f.StringP("password", "P", "", "password of the user")
		f.BoolP("show-window", "s", false, `
			Log on, but use the specified credentials on the network only. The new process uses the same token as the caller, but the system creates a new logon session within LSA, and the process uses the specified credentials as the default credentials.`)
		f.BoolP("net-only", "n", false, "use ")
		f.Int64P("timeout", "t", 30, "grpc timeout in seconds")
	})

	impersonateCmd := &cobra.Command{
		Use:   consts.ImpersonateStr,
		Short: "Impersonate a logged in user.",
		Long:  help.GetHelpFor([]string{consts.ImpersonateStr}),
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			ImpersonateCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
	}
	flags.Bind("", false, impersonateCmd, func(f *pflag.FlagSet) {
		f.Int64P("timeout", "t", 30, "grpc timeout in seconds")
	})
	carapace.Gen(impersonateCmd).PositionalCompletion(carapace.ActionValues().Usage("name of the user account to impersonate"))

	revToSelfCmd := &cobra.Command{
		Use:   consts.RevToSelfStr,
		Short: "Revert to self: lose stolen Windows token",
		Long:  help.GetHelpFor([]string{consts.RevToSelfStr}),
		Run: func(cmd *cobra.Command, args []string) {
			RevToSelfCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
	}
	flags.Bind("", false, revToSelfCmd, func(f *pflag.FlagSet) {
		f.Int64P("timeout", "t", 30, "grpc timeout in seconds")
	})

	getSystemCmd := &cobra.Command{
		Use:   consts.GetSystemStr,
		Short: "Spawns a new sliver session as the NT AUTHORITY\\SYSTEM user (Windows Only)",
		Long:  help.GetHelpFor([]string{consts.GetSystemStr}),
		Run: func(cmd *cobra.Command, args []string) {
			GetSystemCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
	}
	flags.Bind("", false, getSystemCmd, func(f *pflag.FlagSet) {
		f.StringP("process", "p", "spoolsv.exe", "SYSTEM process to inject into (session mode only)")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	makeTokenCmd := &cobra.Command{
		Use:         consts.MakeTokenStr,
		Short:       "Create a new Logon Session with the specified credentials",
		Long:        help.GetHelpFor([]string{consts.MakeTokenStr}),
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
		Run: func(cmd *cobra.Command, args []string) {
			MakeTokenCmd(cmd, con, args)
		},
	}
	flags.Bind("", false, makeTokenCmd, func(f *pflag.FlagSet) {
		f.StringP("username", "u", "", "username of the user to impersonate")
		f.StringP("password", "p", "", "password of the user to impersonate")
		f.StringP("domain", "d", "", "domain of the user to impersonate")
		f.StringP("logon-type", "T", "LOGON_NEW_CREDENTIALS", "logon type to use")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	chmodCmd := &cobra.Command{
		Use:   consts.ChmodStr,
		Short: "Change permissions on a file or directory",
		Long:  help.GetHelpFor([]string{consts.ChmodStr}),
		Args:  cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			filesystem.ChmodCmd(cmd, con, args)
		},
		GroupID: consts.PrivilegesHelpGroup,
	}
	flags.Bind("", false, chmodCmd, func(f *pflag.FlagSet) {
		f.BoolP("recursive", "r", false, "recursively change permissions on files")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})
	carapace.Gen(chmodCmd).PositionalCompletion(
		carapace.ActionValues().Usage("path to file to change mod perms"),
		carapace.ActionValues().Usage("file permissions in octal (eg. 0644)"),
	)

	chownCmd := &cobra.Command{
		Use:   consts.ChownStr,
		Short: "Change owner on a file or directory",
		Long:  help.GetHelpFor([]string{consts.ChownStr}),
		Args:  cobra.ExactArgs(3),
		Run: func(cmd *cobra.Command, args []string) {
			filesystem.ChownCmd(cmd, con, args)
		},
		GroupID: consts.PrivilegesHelpGroup,
	}
	flags.Bind("", false, chownCmd, func(f *pflag.FlagSet) {
		f.BoolP("recursive", "r", false, "recursively change permissions on files")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})
	carapace.Gen(chownCmd).PositionalCompletion(
		carapace.ActionValues().Usage("path to file to change owner for"),
		carapace.ActionValues().Usage("user ID"),
		carapace.ActionValues().Usage("group ID (required)"),
	)

	chtimesCmd := &cobra.Command{
		Use:   consts.ChtimesStr,
		Short: "Change access and modification times on a file (timestomp)",
		Long:  help.GetHelpFor([]string{consts.ChtimesStr}),
		Args:  cobra.ExactArgs(3),
		Run: func(cmd *cobra.Command, args []string) {
			filesystem.ChtimesCmd(cmd, con, args)
		},
		GroupID: consts.PrivilegesHelpGroup,
	}
	flags.Bind("", false, chtimesCmd, func(f *pflag.FlagSet) {
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
		f.Bool("unix", false, "interpret timestamps as Unix seconds")
		f.Bool("unix-ms", false, "interpret timestamps as Unix milliseconds")
		f.Bool("rfc3339", false, "interpret timestamps as RFC3339")
		f.Bool("rfc1123", false, "interpret timestamps as RFC1123")
	})
	carapace.Gen(chtimesCmd).PositionalCompletion(
		carapace.ActionValues().Usage("path to file to change access timestamps"),
		carapace.ActionValues().Usage("last accessed time (default: 2006-01-02 15:04:05; see --help for format flags)"),
		carapace.ActionValues().Usage("last modified time (default: 2006-01-02 15:04:05; see --help for format flags)"),
	)

	getprivsCmd := &cobra.Command{
		Use:         consts.GetPrivsStr,
		Short:       "Get current privileges (Windows only)",
		Long:        help.GetHelpFor([]string{consts.GetPrivsStr}),
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter),
		Run: func(cmd *cobra.Command, args []string) {
			GetPrivsCmd(cmd, con, args)
		},
	}
	flags.Bind("", false, getprivsCmd, func(f *pflag.FlagSet) {
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	// --- VACANT MONARCH custom beacon commands ---

	vmPersistInstallCmd := &cobra.Command{
		Use:   "vm-persist-install",
		Short: "Install persistence on the beacon (registry run key or scheduled task)",
		Long:  "Install persistence via registry HKCU Run key (method=registry) or scheduled task (method=task).",
		Run: func(cmd *cobra.Command, args []string) {
			VMPersistInstallCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmPersistInstallCmd, func(f *pflag.FlagSet) {
		f.StringP("method", "m", "registry", "persistence method: registry or task")
		f.StringP("path", "p", "", "binary path to persist (default: current exe)")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmPersistRemoveCmd := &cobra.Command{
		Use:   "vm-persist-remove",
		Short: "Remove persistence entry installed by vm-persist-install",
		Run: func(cmd *cobra.Command, args []string) {
			VMPersistRemoveCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmPersistRemoveCmd, func(f *pflag.FlagSet) {
		f.StringP("method", "m", "registry", "persistence method: registry or task")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmPersistCheckCmd := &cobra.Command{
		Use:   "vm-persist-check",
		Short: "Check whether persistence is installed on the beacon",
		Run: func(cmd *cobra.Command, args []string) {
			VMPersistCheckCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmPersistCheckCmd, func(f *pflag.FlagSet) {
		f.StringP("method", "m", "registry", "persistence method: registry or task")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmTimestompCmd := &cobra.Command{
		Use:   "vm-timestomp",
		Short: "Modify file timestamps via NtSetInformationFile (anti-forensics)",
		Run: func(cmd *cobra.Command, args []string) {
			VMTimestompCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmTimestompCmd, func(f *pflag.FlagSet) {
		f.StringP("path", "p", "", "path to file to timestomp (use forward slashes or double-backslashes)")
		f.StringP("time", "T", "", "timestamp to set in RFC3339 format (default: 0 = leave unchanged)")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmEventLogClearCmd := &cobra.Command{
		Use:   "vm-eventlog-clear",
		Short: "Clear a Windows event log channel (Security, System, or Application)",
		Run: func(cmd *cobra.Command, args []string) {
			VMEventLogClearCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmEventLogClearCmd, func(f *pflag.FlagSet) {
		f.StringP("channel", "c", "Security", "event log channel: Security, System, or Application")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmSelfDestructCmd := &cobra.Command{
		Use:   "vm-self-destruct",
		Short: "Remove persistence and delete the implant binary (requires --force)",
		Run: func(cmd *cobra.Command, args []string) {
			VMSelfDestructCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmSelfDestructCmd, func(f *pflag.FlagSet) {
		f.BoolP("force", "f", false, "confirm self-destruct (required)")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	vmExecuteBofCmd := &cobra.Command{
		Use:   "vm-execute-bof",
		Short: "Execute a COFF BOF file in-process via the built-in BOF loader",
		Run: func(cmd *cobra.Command, args []string) {
			VMExecuteBofCmd(cmd, con, args)
		},
		GroupID:     consts.PrivilegesHelpGroup,
		Annotations: flags.RestrictTargets(consts.WindowsCmdsFilter, consts.BeaconCmdsFilter),
	}
	flags.Bind("", false, vmExecuteBofCmd, func(f *pflag.FlagSet) {
		f.StringP("file", "f", "", "path to COFF BOF .o file on the operator machine")
		f.String("loot-dir", "", "directory to auto-save loot files (default: ~/SamSec/loot)")
		f.Int64P("timeout", "t", flags.DefaultTimeout, "grpc timeout in seconds")
	})

	return []*cobra.Command{
		runAsCmd, impersonateCmd, revToSelfCmd, makeTokenCmd, getSystemCmd,
		chtimesCmd, chmodCmd, chownCmd, getprivsCmd,
		vmPersistInstallCmd, vmPersistRemoveCmd, vmPersistCheckCmd,
		vmTimestompCmd, vmEventLogClearCmd, vmSelfDestructCmd,
		vmExecuteBofCmd,
	}
}
