structure Tests =
struct

  (* Deterministic pseudo-random byte string (small overflow-safe LCG) for
     round-trip fuzzing - constants stay well within 32-bit int. *)
  fun lcg seed = (seed * 75 + 74) mod 65537
  fun randStr (seed, len) =
    let
      fun go (_, 0, acc) = String.implode (List.rev acc)
        | go (s, k, acc) =
            let val s' = lcg s
            in go (s', k - 1, Char.chr (s' mod 256) :: acc) end
    in
      go (seed, len, [])
    end

  fun roundTrips (enc, dec) s = (dec (enc s) = SOME s)

  (* Round-trips every byte string of length 0..maxLen, distinct seed per
     length, across one codec. Returns true iff all succeed. *)
  fun fuzzOk codec maxLen =
    List.all
      (fn n => roundTrips codec (randStr (n * 101 + 17, n)))
      (List.tabulate (maxLen + 1, fn i => i))

  fun runAll () =
    let
      (* ---- RFC 4648 standard Base32 vectors (Section 10) ---- *)
      val () = Harness.section "RFC 4648 standard Base32 encode"
      val () = Harness.checkString "encode \"\""        ("",                 Base32.encode "")
      val () = Harness.checkString "encode \"f\""       ("MY======",         Base32.encode "f")
      val () = Harness.checkString "encode \"fo\""      ("MZXQ====",         Base32.encode "fo")
      val () = Harness.checkString "encode \"foo\""     ("MZXW6===",         Base32.encode "foo")
      val () = Harness.checkString "encode \"foob\""    ("MZXW6YQ=",         Base32.encode "foob")
      val () = Harness.checkString "encode \"fooba\""   ("MZXW6YTB",         Base32.encode "fooba")
      val () = Harness.checkString "encode \"foobar\""  ("MZXW6YTBOI======", Base32.encode "foobar")

      val () = Harness.section "RFC 4648 standard Base32 decode"
      val () = Harness.check "decode \"\""        (Base32.decode ""                 = SOME "")
      val () = Harness.check "decode \"MY======\""(Base32.decode "MY======"         = SOME "f")
      val () = Harness.check "decode \"MZXQ====\""(Base32.decode "MZXQ===="         = SOME "fo")
      val () = Harness.check "decode \"MZXW6===\""(Base32.decode "MZXW6==="         = SOME "foo")
      val () = Harness.check "decode \"MZXW6YQ=\""(Base32.decode "MZXW6YQ="         = SOME "foob")
      val () = Harness.check "decode \"MZXW6YTB\""(Base32.decode "MZXW6YTB"         = SOME "fooba")
      val () = Harness.check "decode \"MZXW6YTBOI======\""
                 (Base32.decode "MZXW6YTBOI======" = SOME "foobar")
      (* decode is case-insensitive for the standard alphabet *)
      val () = Harness.check "decode lowercase \"my======\""
                 (Base32.decode "my======" = SOME "f")
      val () = Harness.check "decode lowercase \"mzxw6ytboi======\""
                 (Base32.decode "mzxw6ytboi======" = SOME "foobar")

      (* ---- Standard Base32 rejects malformed input ---- *)
      val () = Harness.section "Standard Base32 rejects malformed input"
      val () = Harness.check "reject single char (1 mod 8)"  (Base32.decode "A" = NONE)
      val () = Harness.check "reject 3 data chars (3 mod 8)"  (Base32.decode "MZX" = NONE)
      val () = Harness.check "reject char outside alphabet '1'" (Base32.decode "1" = NONE)
      val () = Harness.check "reject char outside alphabet '8'" (Base32.decode "8" = NONE)
      val () = Harness.check "reject leading pad"             (Base32.decode "=MY=====" = NONE)
      val () = Harness.check "reject data after pad"          (Base32.decode "MY=A====" = NONE)

      (* ---- Trailing bits: only the encoder's own spelling decodes ---- *)
      val () = Harness.section "Decoders reject non-zero trailing bits"
      val () = Harness.check "reject \"MZ======\" (2 data chars)"  (Base32.decode "MZ======" = NONE)
      val () = Harness.check "reject \"MZXR====\" (4 data chars)"  (Base32.decode "MZXR====" = NONE)
      val () = Harness.check "reject \"MZXW7===\" (5 data chars)"  (Base32.decode "MZXW7===" = NONE)
      val () = Harness.check "reject \"MZXW6YR=\" (7 data chars)"  (Base32.decode "MZXW6YR=" = NONE)
      val () = Harness.check "reject unpadded \"MZ\""             (Base32.decode "MZ" = NONE)
      val () = Harness.check "decodeHex rejects \"CP======\""     (Base32.decodeHex "CP======" = NONE)
      val () = Harness.check "decodeCrockford rejects \"CS\""     (Base32.decodeCrockford "CS" = NONE)
      val () = Harness.check "decodeZ rejects \"cb\""             (Base32.encodeZ "f" = "ca" andalso Base32.decodeZ "cb" = NONE)

      (* ---- decodeLenient: expected bytes from Python's base64.b32decode ---- *)
      val () = Harness.section "decodeLenient"
      val letters26 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
      val letters26Bytes =
        "\000\068\050\020\199\066\084\182\053\207\132\101\058\086\215\198"
      val () = Harness.check "26 characters, leftover bits set"
                 (Base32.decodeLenient letters26 = SOME letters26Bytes)
      val () = Harness.check "strict decode still rejects them"   (Base32.decode letters26 = NONE)
      val () = Harness.check "26 characters, lowercase"
                 (Base32.decodeLenient (String.map Char.toLower letters26) = SOME letters26Bytes)
      val () = Harness.check "26 characters, padded"
                 (Base32.decodeLenient (letters26 ^ "======") = SOME letters26Bytes)
      val () = Harness.check "leftover bits, 2 data chars"        (Base32.decodeLenient "MZ" = SOME "f")
      val () = Harness.check "leftover bits, 4 data chars"        (Base32.decodeLenient "MZXR" = SOME "fo")
      val () = Harness.check "leftover bits, 5 data chars"        (Base32.decodeLenient "MZXW7" = SOME "foo")
      val () = Harness.check "leftover bits, 7 data chars"        (Base32.decodeLenient "MZXW6YR" = SOME "foob")
      val () = Harness.check "short and long padding"
                 (Base32.decodeLenient "MY=" = SOME "f" andalso
                  Base32.decodeLenient "MY==========" = SOME "f")
      val () = Harness.check "impossible lengths rejected"
                 (List.all (fn s => Base32.decodeLenient s = NONE)
                    ["M", "MZX", "MZXW6Y", "MZXW6YTBO"])
      val () = Harness.check "bad characters rejected"
                 (List.all (fn s => Base32.decodeLenient s = NONE)
                    ["M1", "MZ XW6YQ", "MY=A====", "M!======"])
      val () = Harness.check "lenient round-trips"
                 (fuzzOk (Base32.encode, Base32.decodeLenient) 64)
      (* a 2-character group has 32 * 32 spellings but only 256 values *)
      val () =
        let
          fun count (alpha, dec) =
            let
              val cs = String.explode alpha
              fun ok a b = Option.isSome (dec (String.implode [a, b]))
            in
              List.foldl
                (fn (a, n) => n + List.length (List.filter (ok a) cs)) 0 cs
            end
        in
          Harness.checkInt "exactly 256 two-character strings decode (standard)"
            (256, count ("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", Base32.decode));
          Harness.checkInt "exactly 256 two-character strings decode (Crockford)"
            (256, count ("0123456789ABCDEFGHJKMNPQRSTVWXYZ", Base32.decodeCrockford))
        end

      val () = Harness.section "Padding length"
      val () =
        List.app
          (fn s => Harness.check ("reject \"" ^ s ^ "\"") (Base32.decode s = NONE))
          [ "MY=", "MY=====", "MY=======", "MY==========", "MZXW6YTB="
          , "MZXW6YTB========", "=", "========" ]
      val () = Harness.check "decodeHex rejects short padding" (Base32.decodeHex "CO=" = NONE)
      (* omitting the padding altogether stays legal *)
      val () = Harness.check "accept unpadded \"MY\""         (Base32.decode "MY" = SOME "f")
      val () = Harness.check "accept unpadded \"MZXW6YTBOI\"" (Base32.decode "MZXW6YTBOI" = SOME "foobar")
      val () = Harness.check "accept unpadded base32hex"      (Base32.decodeHex "CPNMUOJ1E8" = SOME "foobar")
      (* Crockford and z-base-32 have no padding at all *)
      val () = Harness.check "decodeCrockford rejects \"CR======\"" (Base32.decodeCrockford "CR======" = NONE)
      val () = Harness.check "decodeCrockford rejects \"CR=\""      (Base32.decodeCrockford "CR=" = NONE)
      val () = Harness.check "decodeZ rejects \"c3zs6aubqe======\"" (Base32.decodeZ "c3zs6aubqe======" = NONE)

      (* ---- RFC 4648 base32hex vectors (Section 10) ---- *)
      val () = Harness.section "RFC 4648 base32hex encode"
      val () = Harness.checkString "encodeHex \"\""       ("",                 Base32.encodeHex "")
      val () = Harness.checkString "encodeHex \"f\""      ("CO======",         Base32.encodeHex "f")
      val () = Harness.checkString "encodeHex \"fo\""     ("CPNG====",         Base32.encodeHex "fo")
      val () = Harness.checkString "encodeHex \"foo\""    ("CPNMU===",         Base32.encodeHex "foo")
      val () = Harness.checkString "encodeHex \"foob\""   ("CPNMUOG=",         Base32.encodeHex "foob")
      val () = Harness.checkString "encodeHex \"fooba\""  ("CPNMUOJ1",         Base32.encodeHex "fooba")
      val () = Harness.checkString "encodeHex \"foobar\"" ("CPNMUOJ1E8======", Base32.encodeHex "foobar")

      val () = Harness.section "RFC 4648 base32hex decode"
      val () = Harness.check "decodeHex \"CO======\""  (Base32.decodeHex "CO======" = SOME "f")
      val () = Harness.check "decodeHex \"CPNMUOJ1E8======\""
                 (Base32.decodeHex "CPNMUOJ1E8======" = SOME "foobar")
      val () = Harness.check "decodeHex lowercase"
                 (Base32.decodeHex "cpnmuoj1e8======" = SOME "foobar")
      (* base32hex and standard alphabets are distinct: cross-decode must differ *)
      val () = Harness.check "base32hex \"MY\" is not standard \"f\""
                 (Base32.decodeHex "MY======" <> SOME "f")

      (* ---- Crockford Base32 ---- *)
      val () = Harness.section "Crockford Base32 encode"
      val () = Harness.checkString "encodeCrockford \"\""       ("",           Base32.encodeCrockford "")
      val () = Harness.checkString "encodeCrockford \"f\""      ("CR",         Base32.encodeCrockford "f")
      val () = Harness.checkString "encodeCrockford \"foobar\"" ("CSQPYRK1E8", Base32.encodeCrockford "foobar")
      (* Crockford alphabet excludes I, L, O, U entirely *)
      val () = Harness.check "Crockford output omits I/L/O/U"
                 (List.all
                    (fn s =>
                       not (List.exists
                              (fn c => Char.contains "ILOU" c)
                              (String.explode (Base32.encodeCrockford s))))
                    [ "f", "fo", "foo", "foob", "fooba", "foobar"
                    , "\000\001\002\003\004", "hello world", "\255\254\253" ])

      val () = Harness.section "Crockford Base32 decode"
      val () = Harness.check "decodeCrockford \"CR\""         (Base32.decodeCrockford "CR" = SOME "f")
      val () = Harness.check "decodeCrockford \"CSQPYRK1E8\"" (Base32.decodeCrockford "CSQPYRK1E8" = SOME "foobar")
      (* case-insensitive *)
      val () = Harness.check "decodeCrockford lowercase"
                 (Base32.decodeCrockford "csqpyrk1e8" = SOME "foobar")
      (* ambiguity mapping: I and L decode as 1, O decodes as 0 *)
      val () = Harness.check "decodeCrockford I == 1"
                 (Base32.decodeCrockford "CSQPYRKIE8" = SOME "foobar")
      val () = Harness.check "decodeCrockford L == 1"
                 (Base32.decodeCrockford "CSQPYRKLE8" = SOME "foobar")
      val () = Harness.check "decodeCrockford O == 0"
                 (Base32.decodeCrockford "OO" = Base32.decodeCrockford "00")
      (* '-' separators are ignored on decode *)
      val () = Harness.check "decodeCrockford ignores '-'"
                 (Base32.decodeCrockford "CSQP-YRK1-E8" = SOME "foobar")

      (* ---- z-base-32 ---- *)
      val () = Harness.section "z-base-32"
      val () = Harness.checkString "encodeZ \"\""       ("",           Base32.encodeZ "")
      val () = Harness.checkString "encodeZ \"foobar\"" ("c3zs6aubqe", Base32.encodeZ "foobar")
      val () = Harness.check "decodeZ \"c3zs6aubqe\""   (Base32.decodeZ "c3zs6aubqe" = SOME "foobar")

      (* ---- Round-trip fuzz across all four variants ---- *)
      val () = Harness.section "Round-trip fuzz (lengths 0..64)"
      val () = Harness.check "standard round-trips"   (fuzzOk (Base32.encode,          Base32.decode)          64)
      val () = Harness.check "base32hex round-trips"  (fuzzOk (Base32.encodeHex,       Base32.decodeHex)       64)
      val () = Harness.check "crockford round-trips"  (fuzzOk (Base32.encodeCrockford, Base32.decodeCrockford) 64)
      val () = Harness.check "z-base-32 round-trips"  (fuzzOk (Base32.encodeZ,         Base32.decodeZ)         64)

      (* ---- Properties (sml-check, seed 0wx853C49E6748FEA9B default) ----
         decode-of-encode is the central law for every codec in this repo:
         for any byte string, decoding what we just encoded must return the
         original bytes. Fixed vector tests above only cover a handful of
         hand-picked inputs; these properties fuzz across random lengths and
         byte content. *)
      val () = Harness.section "Properties (sml-check)"

      (* Random byte strings of length 0..64, covering every byte value. *)
      val genByteStr : string Check.gen =
        Check.map (String.implode o List.map Char.chr)
          (Check.resize 64 (Check.listOf (Check.choose (0, 255))))

      fun showByteStr (s : string) : string =
        "\"" ^
        String.concat
          (List.map
             (fn c =>
                let val n = Char.ord c
                    fun hx d = if d < 10 then Char.chr (d + 48) else Char.chr (d + 87)
                in String.implode [hx (n div 16), hx (n mod 16)] end)
             (String.explode s))
        ^ "\" (len=" ^ Int.toString (String.size s) ^ ")"

      fun rtProp (enc, dec) =
        Check.forAll genByteStr showByteStr
          (fn s => dec (enc s) = SOME s)

      val () =
        Harness.check "prop: standard Base32 round-trips"
          (case Check.quickCheck (rtProp (Base32.encode, Base32.decode)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: base32hex round-trips"
          (case Check.quickCheck (rtProp (Base32.encodeHex, Base32.decodeHex)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: Crockford Base32 round-trips"
          (case Check.quickCheck (rtProp (Base32.encodeCrockford, Base32.decodeCrockford)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: z-base-32 round-trips"
          (case Check.quickCheck (rtProp (Base32.encodeZ, Base32.decodeZ)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      (* Format invariant: standard Base32 output only ever uses the RFC 4648
         alphabet plus '=' padding. *)
      val () =
        Harness.check "prop: standard Base32 output stays within alphabet+padding"
          (case Check.quickCheck
                  (Check.forAll genByteStr showByteStr
                     (fn s =>
                        List.all
                          (fn c => Char.contains "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=" c)
                          (String.explode (Base32.encode s)))) of
               Check.Passed _ => true
             | Check.Failed _ => false)
    in
      Harness.run ()
    end

  val run = runAll
end
