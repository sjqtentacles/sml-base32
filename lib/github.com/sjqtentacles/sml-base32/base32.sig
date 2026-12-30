(* base32.sig

   Base32 codecs in pure Standard ML, covering the four widely used
   alphabets. All encoders treat the input as an opaque byte string (a
   `string` of 8-bit `char`s) and produce 7-bit ASCII output; all decoders
   return `NONE` on malformed input rather than raising.

     - RFC 4648 standard Base32  (alphabet A-Z 2-7, '=' padding)
     - RFC 4648 base32hex        (alphabet 0-9 A-V, '=' padding)
     - Crockford Base32          (excludes I L O U; no padding; case-
                                  insensitive decode mapping I/L -> 1, O -> 0;
                                  '-' separators are ignored on decode)
     - z-base-32                 (alphabet ybndrfg8ejkmcpqxot1uwisza345h769;
                                  lowercase, no padding)

   Decoders, except `decodeLenient`, accept only what the encoder emits, up to case: the unused bits of
   the last character must be zero, and '=' padding must be exactly as long as
   the encoder makes it. Standard and base32hex padding may also be omitted
   altogether; the two unpadded variants reject '='.

   Standard and base32hex decoding is case-insensitive. Round-trip holds for
   every variant: `decodeX (encodeX s) = SOME s`. *)

signature BASE32 =
sig
  (* RFC 4648 standard Base32. *)
  val encode : string -> string
  val decode : string -> string option

  (* Like `decode`, but drops the unused bits of the last character whatever
     their value, and accepts any number of trailing '='. For input made by
     other software, such as a TOTP secret of 26 random characters: its last 2
     bits belong to no byte and are usually not zero. Characters outside the
     alphabet and impossible lengths (1, 3 or 6 characters over a multiple of
     8) still give NONE. Several strings decode to the same bytes, so do not
     use it where the text itself must be unique. *)
  val decodeLenient : string -> string option

  (* RFC 4648 base32hex (extended-hex alphabet). *)
  val encodeHex : string -> string
  val decodeHex : string -> string option

  (* Crockford Base32. *)
  val encodeCrockford : string -> string
  val decodeCrockford : string -> string option

  (* z-base-32. *)
  val encodeZ : string -> string
  val decodeZ : string -> string option
end
