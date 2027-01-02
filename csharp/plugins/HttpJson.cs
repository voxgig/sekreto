// The shared HTTP-JSON client the plugin provider kinds talk through -
// bounded, redirect-refusing - and the two small helpers that go with it.
//
// PLUGIN CODE. This file is in the VoxgigSekretoPlugins assembly, which
// the core does not reference - so a chain of built-ins links no
// System.Net.Http at all. See docs/design/plugin-providers.md.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;

using Voxgig.Sekreto;

// The port's own tool reads VAULT_KV with JsText's white space.
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("SekretoCli")]

namespace Voxgig.Sekreto.Plugins
{
    internal static class Url
    {
        /// <summary>
        /// Percent-encode a query value the way canonical's
        /// encodeURIComponent does: UTF-8 bytes as uppercase hex, with
        /// `A-Za-z0-9 - _ . ! ~ * ' ( )` left as they are.
        /// </summary>
        internal static string Encode(string text)
        {
            var out_ = new StringBuilder();

            foreach (byte head in Encoding.UTF8.GetBytes(text ?? ""))
            {
                char ch = (char)head;

                if (('A' <= ch && 'Z' >= ch) || ('a' <= ch && 'z' >= ch)
                    || ('0' <= ch && '9' >= ch)
                    || '-' == ch || '_' == ch || '.' == ch || '!' == ch || '~' == ch
                    || '*' == ch || '\'' == ch || '(' == ch || ')' == ch)
                {
                    out_.Append(ch);
                }
                else
                {
                    out_.Append('%').Append(((int)head).ToString("X2"));
                }
            }

            return out_.ToString();
        }
    }
    internal static class Http
    {
        /// <summary>
        /// How much of a response body will be read before the store is treated
        /// as having answered incoherently. Ports carry the same bound.
        ///
        /// <para>Far above anything real - the largest legitimate payload this
        /// library fetches is Doppler's whole-config download, measured in
        /// kilobytes. A bound is needed because the TIMEOUT is not one: ten
        /// seconds on a loopback or datacentre link is gigabytes, and the body is
        /// accumulated in memory before it is parsed. This runs on an
        /// application's startup path, so the failure is the application never
        /// starting.</para>
        /// </summary>
        internal const long MaxBody = 8 * 1024 * 1024;

        // AllowAutoRedirect = false: a vault API never legitimately
        // redirects, and a followed redirect carries X-Vault-Token to the
        // target host, which checkaddr - it validates only the configured
        // address - cannot see. A 3xx then surfaces as a store error.
        private static readonly HttpClient Client =
            new HttpClient(new HttpClientHandler
            {
                AllowAutoRedirect = false,

                // A secrets client dials the address it was configured with
                // and nowhere else. UseProxy defaults to true and resolves
                // from the environment WITHOUT exempting loopback, so with
                // HTTP_PROXY set the vault token for a local dev vault went,
                // in the clear, to whatever that variable named. checkaddr
                // permits plaintext to loopback precisely because nothing
                // leaves the machine.
                UseProxy = false,
            })
            { Timeout = TimeSpan.FromSeconds(10) };

        /// <summary>
        /// One JSON round-trip. Network failure is always an error - an
        /// unreachable store is a store that could not answer. So is a
        /// status-200 body that fails to parse as JSON: a success status
        /// promised JSON, and treating the garble as a miss would fall
        /// through to a weaker store. Error statuses may carry any body -
        /// they are decided on status alone.
        /// </summary>
        internal static (int Status, object Body) FetchJson(
            string method, string url, Dictionary<string, string> headers, string body = null,
            Refuse refuse = null)
        {
            Exception refused = refuse?.Invoke(method, url);
            if (null != refused)
            {
                throw refused;
            }

            Addr.Split(url.Split('?')[0]);

            HttpRequestMessage request;
            try
            {
                request = new HttpRequestMessage(new HttpMethod(method), url);
            }
            catch (FormatException)
            {
                throw new SekretoError(
                    "sekreto: not a valid http(s) address: " + url.Split('?')[0]);
            }

            if (null != body)
            {
                request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
            }

            if (null != headers)
            {
                foreach (var entry in headers)
                {
                    string sent = HeaderValue(entry.Key, entry.Value, url);

                    // Content headers (content-type) live on the content, not
                    // the request; try the request first and fall through.
                    if (!request.Headers.TryAddWithoutValidation(entry.Key, sent)
                        && null != request.Content)
                    {
                        request.Content.Headers.TryAddWithoutValidation(entry.Key, sent);
                    }
                }
            }

            int status;
            string text;
            try
            {
                using HttpResponseMessage response = Client.Send(
                    request, HttpCompletionOption.ResponseHeadersRead);
                status = (int)response.StatusCode;

                if (!Framed(response))
                {
                    throw new SekretoError(
                        "sekreto: malformed response from " + url.Split('?')[0]);
                }

                // Read against MaxBody rather than ReadAsStringAsync, which
                // buffers whatever arrives: an endless body would otherwise be
                // accumulated in memory until the deadline, which on a
                // loopback or datacentre link is gigabytes.
                using Stream stream = response.Content.ReadAsStream();
                var buffer = new byte[64 * 1024];
                using var collected = new MemoryStream();
                int got;
                while (0 < (got = stream.Read(buffer, 0, buffer.Length)))
                {
                    if (MaxBody < collected.Length + got)
                    {
                        // An endless body is a store that could not answer, so
                        // this raises rather than returning a miss.
                        throw new SekretoError(
                            "sekreto: oversized response from " + url.Split('?')[0]);
                    }
                    collected.Write(buffer, 0, got);
                }
                text = Encoding.UTF8.GetString(collected.ToArray());
            }
            catch (SekretoError)
            {
                throw;
            }
            catch (Exception err)
            {
                throw new SekretoError(
                    "sekreto: cannot reach " + url.Split('?')[0] + ": " + Why(err));
            }

            if (!Json.TryParse(text, out object parsed) && 200 == status)
            {
                throw new SekretoError(
                    "sekreto: malformed response from " + url.Split('?')[0]);
            }

            return (status, parsed);
        }

        // A header's value as it is sent, without the blanks at its ends.
        // Refused where it is not printable ASCII: the client writes a line
        // break as it is. The port's own tool sends its token so.
        internal static string HeaderValue(string name, string value, string url)
        {
            string sent = (value ?? "").Trim('\t', '\n', '\r', ' ');

            if (sent.Any(ch => '\t' != ch && (' ' > ch || '~' < ch)))
            {
                throw new SekretoError(
                    "sekreto: cannot send the " + name + " header to " + url.Split('?')[0]
                    + ": it holds a character that no header can carry");
            }

            return sent;
        }

        // One length of digits alone that the client can hold, and none beside
        // a transfer-encoding. It passes over any other, and takes the first of
        // two.
        private static bool Framed(HttpResponseMessage response)
        {
            if (!response.Content.Headers.NonValidated.TryGetValues(
                "Content-Length", out HeaderStringValues lengths))
            {
                return true;
            }

            return 1 == lengths.Count && lengths.ToString().All(char.IsAsciiDigit)
                && null != response.Content.Headers.ContentLength
                && !response.Headers.NonValidated.Contains("Transfer-Encoding");
        }

        // The client's words where no answer had begun. Behind that they
        // repeat the answer, so the error is named alone.
        private static string Why(Exception err)
        {
            bool before = err is OperationCanceledException
                || err is HttpRequestException
                {
                    HttpRequestError: HttpRequestError.NameResolutionError
                        or HttpRequestError.ConnectionError
                        or HttpRequestError.SecureConnectionError
                };

            return before ? err.Message : err.GetType().Name;
        }
    }
    /// <summary>Text as the canonical port reads it.</summary>
    internal static class JsText
    {
        /// <summary>
        /// JavaScript's white space, which Number() trims. U+FEFF is in
        /// it, and U+0085 is not.
        /// </summary>
        internal static bool IsSpace(char ch)
        {
            return (0x09 <= ch && ch <= 0x0D) || (0x2000 <= ch && ch <= 0x200A)
                || 0x20 == ch || 0xA0 == ch || 0x1680 == ch || 0x2028 == ch || 0x2029 == ch
                || 0x202F == ch || 0x205F == ch || 0x3000 == ch || 0xFEFF == ch;
        }

        private static int DigitRun(string text, int from)
        {
            int at = from;
            while (at < text.Length && '0' <= text[at] && text[at] <= '9')
            {
                at++;
            }

            return at;
        }

        // False where the literal is no decimal number of JavaScript's.
        private static bool Decimal(string literal, out double value)
        {
            value = 0;

            int at = DigitRun(literal, 0);
            string whole = literal.Substring(0, at);
            string part = "";

            if (at < literal.Length && '.' == literal[at])
            {
                int end = DigitRun(literal, at + 1);
                part = literal.Substring(at + 1, end - (at + 1));
                at = end;
            }

            if (0 == whole.Length + part.Length)
            {
                return false;
            }

            int exponent = 0;
            if (at < literal.Length && ('e' == literal[at] || 'E' == literal[at]))
            {
                int from = at + 1;
                bool negative = from < literal.Length && '-' == literal[from];
                if (from < literal.Length && ('+' == literal[from] || '-' == literal[from]))
                {
                    from++;
                }

                at = DigitRun(literal, from);
                if (at == from)
                {
                    return false;
                }

                // An exponent this long is past a double, whatever it holds.
                string power = literal.Substring(from, at - from).TrimStart('0');
                exponent = 9 < power.Length
                    ? 999999999
                    : int.Parse("0" + power, CultureInfo.InvariantCulture);
                exponent = negative ? -exponent : exponent;
            }

            if (at != literal.Length)
            {
                return false;
            }

            value = Scaled(whole, part, exponent);
            return true;
        }

        // The host's reader holds an exponent past a thousand to be past
        // any double, whatever digits stand before it. So it is handed a
        // digit, a point, the digits that can move the rounding and a power
        // of ten within its reach. One last digit stands for the rest.
        private static double Scaled(string whole, string part, int exponent)
        {
            string digits = whole + part;
            string mantissa = digits.TrimStart('0');
            if (0 == mantissa.Length)
            {
                return 0;
            }

            long lead = (long)exponent + whole.Length - (digits.Length - mantissa.Length) - 1;
            if (400 < lead)
            {
                return double.PositiveInfinity;
            }

            if (lead < -400)
            {
                return 0;
            }

            string rest = mantissa.Substring(1);
            if (800 < rest.Length)
            {
                bool more = 0 != rest.Substring(800).TrimStart('0').Length;
                rest = rest.Substring(0, 800) + (more ? "1" : "0");
            }

            string power = lead.ToString(CultureInfo.InvariantCulture);
            return double.Parse(
                mantissa.Substring(0, 1) + "." + rest + "e" + power,
                NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent,
                CultureInfo.InvariantCulture);
        }

        private static int DigitOf(char ch)
        {
            if ('0' <= ch && ch <= '9')
            {
                return ch - '0';
            }

            if ('a' <= ch && ch <= 'f')
            {
                return ch - 'a' + 10;
            }

            return 'A' <= ch && ch <= 'F' ? ch - 'A' + 10 : 16;
        }

        // The bits in one digit of a literal that starts 0x, 0o or 0b.
        private static int BitsOf(char kind)
        {
            switch (kind)
            {
                case 'x':
                case 'X':
                    return 4;
                case 'o':
                case 'O':
                    return 3;
                case 'b':
                case 'B':
                    return 1;
                default:
                    return 0;
            }
        }

        // Rounded once: the leading bits a long holds, with one more that
        // says whether any bit after them was set, times a power of two.
        private static double Radixed(string digits, int bits)
        {
            long kept = 0;
            int dropped = 0;
            bool sticky = false;

            foreach (char ch in digits)
            {
                int digit = DigitOf(ch);
                if (1 << bits <= digit)
                {
                    return double.NaN;
                }

                for (int bit = bits - 1; 0 <= bit; bit--)
                {
                    bool set = 1 == ((digit >> bit) & 1);
                    if (0 == kept >> 62)
                    {
                        kept = (kept << 1) | (set ? 1L : 0L);
                    }
                    else
                    {
                        dropped = Math.Min(dropped + 1, 4096);
                        sticky |= set;
                    }
                }
            }

            return Math.ScaleB((double)(kept | (sticky ? 1L : 0L)), dropped);
        }

        /// <summary>
        /// Text as the canonical's Number() reads it: NaN where it is no
        /// number there.
        /// </summary>
        internal static double Number(string text)
        {
            int from = 0;
            int upto = text.Length;
            while (from < upto && IsSpace(text[from]))
            {
                from++;
            }

            while (from < upto && IsSpace(text[upto - 1]))
            {
                upto--;
            }

            string literal = text.Substring(from, upto - from);
            if (0 == literal.Length)
            {
                return 0;
            }

            if (2 < literal.Length && '0' == literal[0] && 0 != BitsOf(literal[1]))
            {
                return Radixed(literal.Substring(2), BitsOf(literal[1]));
            }

            double sign = '-' == literal[0] ? -1 : 1;
            if ('-' == literal[0] || '+' == literal[0])
            {
                literal = literal.Substring(1);
            }

            if ("Infinity" == literal)
            {
                return sign * double.PositiveInfinity;
            }

            return Decimal(literal, out double value) ? sign * value : double.NaN;
        }
    }

    /// <summary>Helpers shared by the plugin providers.</summary>
    internal static class Renew
    {
        /// <summary>
        /// The instant a logged-in token should be renewed: shortly before
        /// an expiry given in seconds runs out (now + max(seconds - 60, 1)),
        /// or never when the expiry is missing, zero or unreadable. Azure's
        /// endpoints may send expires_in as a string, so text counts, read
        /// as the canonical's Number() reads it.
        /// </summary>
        internal static DateTimeOffset At(object expires)
        {
            double seconds;

            try
            {
                seconds = expires is string text
                    ? JsText.Number(text)
                    : null == expires ? 0 : Convert.ToDouble(expires, CultureInfo.InvariantCulture);
            }
            catch (FormatException)
            {
                seconds = 0;
            }
            catch (InvalidCastException)
            {
                seconds = 0;
            }
            catch (OverflowException)
            {
                seconds = 0;
            }

            // A century outruns any real lease; anything longer (or NaN)
            // simply never renews, like a missing expiry - and stays
            // representable as a timestamp.
            if (double.IsNaN(seconds) || 0 >= seconds || 3153600000d < seconds)
            {
                return DateTimeOffset.MaxValue;
            }

            return DateTimeOffset.UtcNow.AddSeconds(Math.Max(seconds - 60, 1));
        }
    }
}
