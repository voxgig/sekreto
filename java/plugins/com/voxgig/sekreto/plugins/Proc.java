// Running a child process to completion, shared by the two plugins that
// read a secret through somebody else's CLI - boru and secretspec.
//
// In the core of no port: a kind that spawns a process is a plugin.

package com.voxgig.sekreto.plugins;

import com.voxgig.sekreto.Sekreto.SekretoError;
import com.voxgig.sekreto.Support;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class Proc {

  private Proc() {}

  /** What a finished child process left behind. */
  public static final class Ran {
    final String out;
    final String why;
    final int status;

    Ran(String out, String why, int status) {
      this.out = out;
      this.why = why;
      this.status = status;
    }
  }

  /**
   * An argument or a variable of a child, as the text whose bytes the JVM
   * writes as the UTF-8 of `text`. Written by the locale it would hold `?`
   * for a character, and so ask for another secret.
   */
  static String childtext(String text, String command) {
    return shaped(text.getBytes(StandardCharsets.UTF_8), command);
  }

  /** A path for a child, by the rule of {@link Support#pathof}. */
  static String childpath(String text, String command) {
    Charset named = Support.ownname(text) ? Support.written() : StandardCharsets.UTF_8;
    return shaped(text.getBytes(named), command);
  }

  private static String shaped(byte[] raw, String command) {
    // An older JVM writes a child's text in the default encoding.
    boolean older = '/' == java.io.File.separatorChar && 19 > Runtime.version().feature();
    Charset written = older ? Charset.defaultCharset() : Support.written();
    String text = new String(raw, written);
    if (!Arrays.equals(raw, text.getBytes(written))) {
      throw new SekretoError("sekreto: cannot run " + command
          + ": the JVM hands over no text past ASCII in this locale (use a UTF-8 one)");
    }
    return text;
  }

  /**
   * Run a child to completion and collect both its streams.
   *
   * <p>The two streams are drained CONCURRENTLY. Reading stdout to EOF and
   * only then reading stderr deadlocks the moment the child writes more than
   * one pipe buffer (64 KiB on Linux) to stderr: the parent is blocked
   * waiting for stdout, the child is blocked waiting for room on stderr, and
   * neither can move. Nothing in this library sets a timeout, so that hang is
   * permanent - `get()` simply never returns. secretspec's diagnostics are
   * box-drawn and reach that size easily.
   *
   * <p>The child's stdin is closed rather than left open on a pipe nobody
   * writes to, so a CLI that reads it - one prompting for a passphrase when
   * its environment variable is absent - sees EOF and gives up instead of
   * waiting forever.
   */
  public static Ran runcmd(ProcessBuilder builder, String command) {
    try {
      Process process = builder.start();

      process.getOutputStream().close();

      ByteArrayOutputStream errbuf = new ByteArrayOutputStream();
      Thread drain =
          new Thread(
              () -> {
                try {
                  process.getErrorStream().transferTo(errbuf);
                } catch (IOException err) {
                  // The child went away mid-write; waitFor reports how.
                }
              });
      drain.setDaemon(true);
      drain.start();

      String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      int status = process.waitFor();
      drain.join();

      return new Ran(out, new String(errbuf.toByteArray(), StandardCharsets.UTF_8).trim(), status);
    } catch (IOException err) {
      throw new SekretoError("sekreto: cannot run " + command + ": " + err.getMessage());
    } catch (InterruptedException err) {
      Thread.currentThread().interrupt();
      throw new SekretoError("sekreto: interrupted running " + command);
    }
  }
}
