// Running a child process, for the two provider kinds that shell out.
//
// PLUGIN CODE. This file is in the VoxgigSekretoPlugins assembly, which
// the core does not reference - so the core links no
// System.Diagnostics.Process. See docs/design/plugin-providers.md.

using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;

using Voxgig.Sekreto;

namespace Voxgig.Sekreto.Plugins
{
    /// <summary>What a finished child process left behind.</summary>
    internal readonly struct Ran
    {
        internal Ran(string outtext, string why, int status)
        {
            Out = outtext;
            Why = why;
            Status = status;
        }

        internal string Out { get; }

        internal string Why { get; }

        internal int Status { get; }
    }
    internal static class Child
    {
        /// <summary>
        /// Run a child to completion and collect both its streams.
        ///
        /// <para>The two streams are drained CONCURRENTLY. Reading stdout to
        /// EOF and only then reading stderr deadlocks the moment the child
        /// writes more than one pipe buffer (64 KiB on Linux) to stderr: the
        /// parent is blocked waiting for stdout, the child is blocked waiting
        /// for room on stderr, and neither can move. Nothing in this library
        /// sets a timeout, so that hang is permanent. secretspec's
        /// diagnostics are box-drawn and reach that size easily.</para>
        ///
        /// <para>The child's stdin is closed rather than inherited, so a CLI
        /// that reads it - one prompting for a passphrase when its
        /// environment variable is absent - sees EOF and gives up instead of
        /// waiting forever on the parent's own console.</para>
        /// </summary>
        internal static Ran Run(ProcessStartInfo start, string command)
        {
            try
            {
                using Process process = Process.Start(start);

                process.StandardInput.Close();

                // Started before stdout is read, so the child always has a
                // reader on both pipes.
                Task<string> errtask = Drained(process.StandardError);
                string outtext = Drained(process.StandardOutput).GetAwaiter().GetResult();
                string why = errtask.GetAwaiter().GetResult();

                process.WaitForExit();

                return new Ran(outtext, why.Trim(), process.ExitCode);
            }
            catch (Exception err)
            {
                throw new SekretoError("sekreto: cannot run " + command + ": " + err.Message);
            }
        }

        // The reader itself would take the first bytes for the sign of an
        // encoding, and on Windows begin with the console's.
        private static async Task<string> Drained(StreamReader reader)
        {
            using var held = new MemoryStream();
            await reader.BaseStream.CopyToAsync(held).ConfigureAwait(false);
            return Encoding.UTF8.GetString(held.ToArray());
        }
    }
}
