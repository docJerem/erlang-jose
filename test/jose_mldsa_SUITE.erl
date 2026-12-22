%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% ML-DSA for JOSE (RFC 9964).
%%%
%%% The `jwk' group only parses and serializes keys and runs everywhere.
%%% The `supported' group needs an ML-DSA provider: Erlang/OTP 29.2 or
%%% later built against OpenSSL 3.5 or later. It is skipped otherwise,
%%% unless the environment variable JOSE_REQUIRE_MLDSA is set to "1", in
%%% which case it fails: CI uses this so that the group cannot be skipped
%%% silently on the job that is meant to run it.
%%% The `unsupported' group runs when there is no ML-DSA provider.
%%%-------------------------------------------------------------------
-module(jose_mldsa_SUITE).

-include_lib("common_test/include/ct.hrl").

%% ct.
-export([all/0]).
-export([groups/0]).
-export([init_per_suite/1]).
-export([end_per_suite/1]).
-export([init_per_group/2]).
-export([end_per_group/2]).

%% Tests.
-export([jwk_rfc9964_from_map_and_to_map/1]).
-export([jwk_rfc9964_thumbprint/1]).
-export([jwk_rfc9964_to_public/1]).
-export([jwk_rejects_invalid_keys/1]).
-export([jws_alg_from_map_and_to_map/1]).
-export([jws_rejects_unknown_mldsa_alg/1]).
-export([jwk_merge/1]).
-export([pem_public_without_provider/1]).
-export([mldsa_module/1]).
-export([unsupported_pem_private/1]).
-export([rfc9964_seed_to_public/1]).
-export([rfc9964_verify/1]).
-export([supports/1]).
-export([generate_key/1]).
-export([sign_and_verify/1]).
-export([sign_is_hedged/1]).
-export([sign_rejects_other_alg/1]).
-export([verify_rejects_other_alg/1]).
-export([verify_rejects_altered_signature/1]).
-export([verify_rejects_wrong_signature_length/1]).
-export([verify_rejects_other_key/1]).
-export([pem_seed/1]).
-export([pem_both/1]).
-export([pem_both_inconsistent/1]).
-export([jwk_from_map_inconsistent_pub/1]).
-export([verify_with_alg_of_another_family/1]).
-export([pem_expanded_only/1]).
-export([pem_public/1]).
-export([pem_certificate/1]).
-export([pem_encrypted/1]).
-export([kty_from_der_and_to_der/1]).
-export([kty_from_map_and_to_map/1]).
-export([kty_from_pem_and_to_pem/1]).
-export([kty_sign_and_verify/1]).
-export([alg_sign_and_verify/1]).
-export([unsupported_supports/1]).
-export([unsupported_operations/1]).

%% Macros.
-define(ALGS, [<<"ML-DSA-44">>, <<"ML-DSA-65">>, <<"ML-DSA-87">>]).

all() ->
	[
		{group, jwk},
		{group, provider},
		{group, supported},
		{group, unsupported}
	].

groups() ->
	[
		{jwk, [parallel], [
			jwk_rfc9964_from_map_and_to_map,
			jwk_rfc9964_thumbprint,
			jwk_rfc9964_to_public,
			jwk_rejects_invalid_keys,
			jwk_merge,
			jws_alg_from_map_and_to_map,
			jws_rejects_unknown_mldsa_alg,
			pem_public_without_provider
		]},
		{provider, [], [
			mldsa_module
		]},
		{supported, [parallel], [
			rfc9964_seed_to_public,
			rfc9964_verify,
			supports,
			generate_key,
			sign_and_verify,
			sign_is_hedged,
			sign_rejects_other_alg,
			verify_rejects_other_alg,
			verify_rejects_altered_signature,
			verify_rejects_wrong_signature_length,
			verify_rejects_other_key,
			pem_seed,
			pem_both,
			pem_both_inconsistent,
			jwk_from_map_inconsistent_pub,
			verify_with_alg_of_another_family,
			pem_expanded_only,
			pem_public,
			pem_certificate,
			pem_encrypted,
			kty_from_der_and_to_der,
			kty_from_map_and_to_map,
			kty_from_pem_and_to_pem,
			kty_sign_and_verify,
			alg_sign_and_verify
		]},
		{unsupported, [parallel], [
			unsupported_supports,
			unsupported_operations,
			unsupported_pem_private
		]}
	].

init_per_suite(Config) ->
	{ok, _} = application:ensure_all_started(jose),
	ct_property_test:init_per_suite(Config).

end_per_suite(_Config) ->
	_ = application:stop(jose),
	ok.

init_per_group(G, Config) when G =:= supported orelse G =:= provider ->
	case {jose_mldsa:is_supported(), os:getenv("JOSE_REQUIRE_MLDSA")} of
		{true, _} ->
			jose_ct:start(G, Config);
		{false, "1"} ->
			ct:fail("JOSE_REQUIRE_MLDSA=1 but no ML-DSA provider is available");
		{false, _} ->
			{skip, "no ML-DSA provider: requires Erlang/OTP 29.2+ built against OpenSSL 3.5+"}
	end;
init_per_group(G=unsupported, Config) ->
	case jose_mldsa:is_supported() of
		true ->
			{skip, "an ML-DSA provider is available"};
		false ->
			jose_ct:start(G, Config)
	end;
init_per_group(Group, Config) ->
	jose_ct:start(Group, Config).

end_per_group(_Group, Config) ->
	jose_ct:stop(Config),
	ok.

%%====================================================================
%% Tests: jwk
%%====================================================================

% RFC 9964, Appendix A.1: the private keys round trip unchanged.
jwk_rfc9964_from_map_and_to_map(Config) ->
	lists:foreach(fun(ALG) ->
		JWKMap = rfc9964_jwk_map(ALG, Config),
		JWK = jose_jwk:from_map(JWKMap),
		{_, JWKMap} = jose_jwk:to_map(JWK),
		JWK = jose_jwk:from_binary(element(2, jose_jwk:to_binary(JWK)))
	end, ?ALGS).

% RFC 9964, Section 6: the thumbprint is computed over "alg", "kty" and
% "pub". The "kid" of the examples is that thumbprint.
jwk_rfc9964_thumbprint(Config) ->
	lists:foreach(fun(ALG) ->
		JWKMap = #{ <<"kid">> := KID, <<"pub">> := Pub } = rfc9964_jwk_map(ALG, Config),
		JWK = jose_jwk:from_map(JWKMap),
		KID = jose_jwk:thumbprint(JWK),
		KID = jose_jwk:thumbprint(jose_jwk:to_public(JWK)),
		{_, ThumbprintMap} = jose_jwk:to_thumbprint_map(JWK),
		ThumbprintMap = #{ <<"alg">> => ALG, <<"kty">> => <<"AKP">>, <<"pub">> => Pub }
	end, ?ALGS).

% RFC 9964, Section 3: "priv" is not part of a public key.
jwk_rfc9964_to_public(Config) ->
	lists:foreach(fun(ALG) ->
		JWKMap = rfc9964_jwk_map(ALG, Config),
		PublicJWK = jose_jwk:to_public(jose_jwk:from_map(JWKMap)),
		{_, PublicJWKMap} = jose_jwk:to_map(PublicJWK),
		PublicJWKMap = maps:remove(<<"priv">>, JWKMap),
		PublicJWK = jose_jwk:from_map(PublicJWKMap)
	end, ?ALGS).

jwk_rejects_invalid_keys(Config) ->
	JWKMap = #{ <<"pub">> := Pub, <<"priv">> := Priv } = rfc9964_jwk_map(<<"ML-DSA-44">>, Config),
	% "alg" is required and selects the algorithm.
	{error, {missing_required_keys, [<<"alg">>]}} = jose_jwk:from_map(maps:remove(<<"alg">>, JWKMap)),
	{error, {unsupported_akp_alg, <<"ML-DSA-99">>}} = jose_jwk:from_map(JWKMap#{ <<"alg">> => <<"ML-DSA-99">> }),
	{error, {unsupported_akp_alg, <<"ES256">>}} = jose_jwk:from_map(JWKMap#{ <<"alg">> => <<"ES256">> }),
	% "pub" is required and has the length of the parameter set.
	ok = must_raise(fun() -> jose_jwk:from_map(maps:remove(<<"pub">>, JWKMap)) end),
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"alg">> => <<"ML-DSA-65">> }) end),
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"pub">> => truncate(Pub) }) end),
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"pub">> => extend(Pub) }) end),
	% "priv" is the 32-byte seed.
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"priv">> => truncate(Priv) }) end),
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"priv">> => extend(Priv) }) end),
	ok = must_raise(fun() -> jose_jwk:from_map(JWKMap#{ <<"priv">> => <<>> }) end),
	ok.

jws_alg_from_map_and_to_map(Config) ->
	ct_property_test:quickcheck(
		jose_jws_alg_mldsa_props:prop_from_map_and_to_map(),
		Config).

% "alg" is a parameter of the key: merging keeps it, and it cannot be changed
% to another parameter set, whose "pub" has another length.
jwk_merge(Config) ->
	Map = rfc9964_jwk_map(<<"ML-DSA-44">>, Config),
	JWK = jose_jwk:from_map(Map),
	{_, Merged} = jose_jwk:to_map(jose_jwk:merge(JWK, #{ <<"kid">> => <<"other">>, <<"use">> => <<"sig">> })),
	Merged = Map#{ <<"kid">> => <<"other">>, <<"use">> => <<"sig">> },
	ok = must_raise(fun() -> jose_jwk:merge(JWK, #{ <<"alg">> => <<"ML-DSA-65">> }) end),
	ok = must_raise(fun() -> jose_jwk:merge(JWK, #{ <<"alg">> => <<"EdDSA">> }) end),
	ok.

% Public keys are imported without an ML-DSA provider, on the Erlang/OTP
% releases whose `public_key' decodes them.
pem_public_without_provider(Config) ->
	Expected = jose_jwk:to_key(jose_jwk:to_public(jose_jwk:from_map(rfc9964_jwk_map(<<"ML-DSA-44">>, Config)))),
	lists:foreach(fun(File) ->
		case jose_jwk:from_pem_file(data_file(File, Config)) of
			{error, _} ->
				false = jose_mldsa:is_supported(),
				ok;
			JWK ->
				Expected = jose_jwk:to_key(JWK),
				ok
		end
	end, ["pem/ml-dsa-44-pub.pem", "pem/ml-dsa-44-cert.pem"]).

%%====================================================================
%% Tests: provider
%%====================================================================

% Not in a parallel group: it changes the provider of the whole node.
mldsa_module(Config) ->
	Module = jose:mldsa_module(),
	JWK = jose_jwk:from_map(rfc9964_jwk_map(<<"ML-DSA-44">>, Config)),
	JWS = rfc9964_jws(<<"ML-DSA-44">>, Config),
	try
		ok = jose:mldsa_module(jose_mldsa_unsupported),
		jose_mldsa_unsupported = jose:mldsa_module(),
		false = jose_mldsa:is_supported(),
		[{jwe, _, _, _}, {jwk, {kty, KTYs}, _}, {jws, {alg, ALGs}}] = jose_jwa:supports(),
		false = lists:member(<<"AKP">>, KTYs),
		?ALGS = ?ALGS -- ALGs,
		ok = must_raise(operation_not_supported, fun() -> jose_jws:verify(JWK, JWS) end),
		ok = jose:mldsa_module(crypto),
		jose_mldsa_crypto = jose:mldsa_module(),
		{true, _, _} = jose_jws:verify(JWK, JWS)
	after
		ok = jose:mldsa_module(Module)
	end,
	Module = jose:mldsa_module(),
	true = jose_mldsa:is_supported(),
	ok.

% Only the three registered algorithms are ML-DSA: anything else that looks
% like one is handled as any other unknown "alg".
jws_rejects_unknown_mldsa_alg(Config) ->
	Unknown = jose_jws:from_map(#{ <<"alg">> => <<"UNKNOWN">> }),
	JWK = jose_jwk:from_map(rfc9964_jwk_map(<<"ML-DSA-44">>, Config)),
	[_, Payload, Signature] = binary:split(rfc9964_jws(<<"ML-DSA-44">>, Config), <<".">>, [global]),
	lists:foreach(fun(ALG) ->
		Unknown = jose_jws:from_map(#{ <<"alg">> => ALG }),
		Protected = jose_jwa_base64url:encode(jose:encode(#{ <<"alg">> => ALG })),
		ok = must_not_verify(fun() -> jose_jws:verify(JWK, <<Protected/binary, $., Payload/binary, $., Signature/binary>>) end)
	end, [<<"ML-DSA-99">>, <<"ML-DSA-">>, <<"ML-DSA-44x">>, <<"ML-DSA-4">>, <<"ml-dsa-44">>, <<"ML-DSA">>]).

%%====================================================================
%% Tests: supported
%%====================================================================

% RFC 9964, Appendix A.1: the public key is derived from the seed.
rfc9964_seed_to_public(Config) ->
	lists:foreach(fun(ALG) ->
		JWKMap = #{ <<"priv">> := Priv } = rfc9964_jwk_map(ALG, Config),
		JWK = jose_jwk:from_map(maps:remove(<<"kid">>, JWKMap)),
		Seed = jose_jwa_base64url:decode(Priv),
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode), Seed})
	end, ?ALGS).

% RFC 9964, Appendix A.1: the example signatures verify. They cannot be
% reproduced since signing is randomized.
rfc9964_verify(Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:from_map(rfc9964_jwk_map(ALG, Config)),
		JWS = rfc9964_jws(ALG, Config),
		{true, Payload, _} = jose_jws:verify(JWK, JWS),
		{true, Payload, _} = jose_jws:verify(jose_jwk:to_public(JWK), JWS),
		{true, Payload, _} = jose_jws:verify_strict(JWK, [ALG], JWS),
		{false, Payload, _} = jose_jws:verify_strict(JWK, ?ALGS -- [ALG], JWS)
	end, ?ALGS).

supports(_Config) ->
	[{jwe, _, _, _}, {jwk, {kty, KTYs}, _}, {jws, {alg, ALGs}}] = jose_jwa:supports(),
	true = lists:member(<<"AKP">>, KTYs),
	[] = ?ALGS -- ALGs,
	ok.

generate_key(_Config) ->
	lists:foreach(fun(ALG) ->
		ParameterSet = binary_to_atom(ALG, unicode),
		JWK1 = jose_jwk:generate_key({akp, ParameterSet}),
		JWK2 = jose_jwk:generate_key({akp, ParameterSet}),
		true = JWK1 =/= JWK2,
		{_, #{ <<"alg">> := ALG, <<"kty">> := <<"AKP">>, <<"priv">> := Priv, <<"pub">> := Pub }} = jose_jwk:to_map(JWK1),
		32 = byte_size(jose_jwa_base64url:decode(Priv)),
		true = jose_mldsa:publickeybytes(ParameterSet) =:= byte_size(jose_jwa_base64url:decode(Pub)),
		% A key generated from another key has the same algorithm.
		{_, #{ <<"alg">> := ALG }} = jose_jwk:to_map(jose_jwk:generate_key(JWK1)),
		{_, #{ <<"alg">> := ALG }} = jose_jwk:to_map(jose_jwk:generate_key(jose_jwk:to_public(JWK1))),
		% A key generated for a JWS has the algorithm of the JWS.
		{_, #{ <<"alg">> := ALG }} = jose_jwk:to_map(jose_jws:generate_key(#{ <<"alg">> => ALG }))
	end, ?ALGS).

sign_and_verify(_Config) ->
	lists:foreach(fun(ALG) ->
		ParameterSet = binary_to_atom(ALG, unicode),
		JWK = jose_jwk:generate_key({akp, ParameterSet}),
		PublicJWK = jose_jwk:to_public(JWK),
		Payload = <<"payload">>,
		% The algorithm of the key is used by default.
		{_, Compact} = jose_jws:compact(jose_jwk:sign(Payload, JWK)),
		{true, Payload, JWS} = jose_jwk:verify(Compact, PublicJWK),
		{_, #{ <<"alg">> := ALG }} = jose_jws:to_map(JWS),
		[_, _, Signature] = binary:split(Compact, <<".">>, [global]),
		true = jose_mldsa:signaturebytes(ParameterSet) =:= byte_size(jose_jwa_base64url:decode(Signature)),
		% A public key cannot sign.
		ok = must_raise(fun() -> jose_jwk:sign(Payload, PublicJWK) end)
	end, ?ALGS).

sign_is_hedged(_Config) ->
	JWK = jose_jwk:generate_key({akp, 'ML-DSA-44'}),
	{_, Compact1} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
	{_, Compact2} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
	true = Compact1 =/= Compact2,
	{true, _, _} = jose_jwk:verify(Compact1, JWK),
	{true, _, _} = jose_jwk:verify(Compact2, JWK),
	ok.

% A key can only sign with its own algorithm.
sign_rejects_other_alg(_Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}),
		lists:foreach(fun(OtherALG) ->
			ok = must_raise(fun() -> jose_jws:sign(JWK, <<"payload">>, #{ <<"alg">> => OtherALG }) end)
		end, (?ALGS -- [ALG]) ++ [<<"EdDSA">>, <<"ES256">>, <<"HS256">>, <<"RS256">>])
	end, ?ALGS).

% A signature is only verified with the algorithm of the key.
verify_rejects_other_alg(_Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}),
		{_, Compact} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
		[_, Payload, Signature] = binary:split(Compact, <<".">>, [global]),
		lists:foreach(fun(OtherALG) ->
			Protected = jose_jwa_base64url:encode(jose:encode(#{ <<"alg">> => OtherALG })),
			Forged = <<Protected/binary, $., Payload/binary, $., Signature/binary>>,
			ok = must_not_verify(fun() -> jose_jws:verify(JWK, Forged) end)
		end, (?ALGS -- [ALG]) ++ [<<"EdDSA">>, <<"ES256">>, <<"HS256">>, <<"RS256">>])
	end, ?ALGS).

verify_rejects_altered_signature(_Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}),
		{_, Compact} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
		[Protected, Payload, Signature] = binary:split(Compact, <<".">>, [global]),
		<<Head, Rest/binary>> = jose_jwa_base64url:decode(Signature),
		Altered = jose_jwa_base64url:encode(<<(Head bxor 1), Rest/binary>>),
		{false, _, _} = jose_jws:verify(JWK, <<Protected/binary, $., Payload/binary, $., Altered/binary>>),
		OtherPayload = jose_jwa_base64url:encode(<<"other">>),
		{false, _, _} = jose_jws:verify(JWK, <<Protected/binary, $., OtherPayload/binary, $., Signature/binary>>)
	end, ?ALGS).

% FIPS 204, Section 3.6.2: a signature of the wrong length is rejected.
verify_rejects_wrong_signature_length(_Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}),
		{_, Compact} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
		[Protected, Payload, Signature] = binary:split(Compact, <<".">>, [global]),
		lists:foreach(fun(BadSignature) ->
			{false, _, _} = jose_jws:verify(JWK, <<Protected/binary, $., Payload/binary, $., BadSignature/binary>>)
		end, [truncate(Signature), extend(Signature), <<>>])
	end, ?ALGS).

verify_rejects_other_key(_Config) ->
	lists:foreach(fun(ALG) ->
		ParameterSet = binary_to_atom(ALG, unicode),
		JWK = jose_jwk:generate_key({akp, ParameterSet}),
		OtherJWK = jose_jwk:generate_key({akp, ParameterSet}),
		{_, Compact} = jose_jws:compact(jose_jwk:sign(<<"payload">>, JWK)),
		{false, _, _} = jose_jwk:verify(Compact, OtherJWK)
	end, ?ALGS).

% The PEM files were generated by OpenSSL from the seed of RFC 9964,
% Appendix A.1.

% RFC 9881, Section 6: PKCS #8 with the seed only.
pem_seed(Config) ->
	JWK = rfc9964_jwk(<<"ML-DSA-44">>, Config),
	JWK = jose_jwk:from_pem_file(data_file("pem/ml-dsa-44-seed.pem", Config)),
	ok.

% RFC 9881, Section 6: PKCS #8 with both the seed and the expanded key.
pem_both(Config) ->
	JWK = rfc9964_jwk(<<"ML-DSA-44">>, Config),
	JWK = jose_jwk:from_pem_file(data_file("pem/ml-dsa-44-both.pem", Config)),
	ok.

% RFC 9881, Section 6: the expanded key must match the seed.
% RFC 9964, Section 7.4: a private key whose "pub" is not the public key of
% its seed is rejected, and the error does not carry the key.
jwk_from_map_inconsistent_pub(Config) ->
	Map = rfc9964_jwk_map(<<"ML-DSA-44">>, Config),
	{_, #{ <<"pub">> := OtherPub }} = jose_jwk:to_map(jose_jwk:generate_key({akp, 'ML-DSA-44'})),
	ok = must_raise({inconsistent_mldsa_private_key, 'ML-DSA-44'}, fun() -> jose_jwk:from_map(Map#{ <<"pub">> := OtherPub }) end),
	ok = must_raise({inconsistent_mldsa_private_key, 'ML-DSA-44'}, fun() -> jose_jwk:merge(jose_jwk:from_map(Map), #{ <<"pub">> => OtherPub }) end),
	% The same "pub" alone is a valid public key.
	{_, #{ <<"pub">> := OtherPub }} = jose_jwk:to_map(jose_jwk:from_map(maps:remove(<<"priv">>, Map#{ <<"pub">> := OtherPub }))),
	ok.

% A JWS whose "alg" is not an ML-DSA one does not verify with an AKP key.
verify_with_alg_of_another_family(Config) ->
	JWK = jose_jwk:from_map(rfc9964_jwk_map(<<"ML-DSA-44">>, Config)),
	[_, Payload, Signature] = binary:split(rfc9964_jws(<<"ML-DSA-44">>, Config), <<".">>, [global]),
	lists:foreach(fun(ALG) ->
		Protected = jose_jwa_base64url:encode(jose:encode(#{ <<"alg">> => ALG })),
		{false, _, _} = jose_jws:verify(JWK, <<Protected/binary, $., Payload/binary, $., Signature/binary>>)
	end, [<<"EdDSA">>, <<"ES256">>, <<"HS256">>, <<"RS256">>, <<"PS256">>]),
	ok.

pem_both_inconsistent(Config) ->
	{ok, PEM} = file:read_file(data_file("pem/ml-dsa-44-both.pem", Config)),
	[{Type, DER, not_encrypted}] = public_key:pem_decode(PEM),
	Size = byte_size(DER) - 1,
	<<Head:Size/binary, Last>> = DER,
	BadPEM = public_key:pem_encode([{Type, <<Head/binary, (Last bxor 1)>>, not_encrypted}]),
	{error, {inconsistent_mldsa_private_key, mldsa44}} = jose_jwk:from_pem(BadPEM),
	ok.

% RFC 9964, Section 4: the private key is the seed, which an expanded key
% does not provide.
pem_expanded_only(Config) ->
	{error, {mldsa_seed_required, mldsa44}} = jose_jwk:from_pem_file(data_file("pem/ml-dsa-44-expanded.pem", Config)),
	ok.

pem_public(Config) ->
	PublicJWK = jose_jwk:to_public(rfc9964_jwk(<<"ML-DSA-44">>, Config)),
	PublicJWK = jose_jwk:from_pem_file(data_file("pem/ml-dsa-44-pub.pem", Config)),
	ok.

pem_certificate(Config) ->
	PublicJWK = jose_jwk:to_public(rfc9964_jwk(<<"ML-DSA-44">>, Config)),
	PublicJWK = jose_jwk:from_pem_file(data_file("pem/ml-dsa-44-cert.pem", Config)),
	ok.

pem_encrypted(_Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}),
		Password = <<"password">>,
		{_, EncryptedPEM} = jose_jwk:to_pem(Password, JWK),
		{_, EncryptedDER} = jose_jwk:to_der(Password, JWK),
		JWK = jose_jwk:from_pem(Password, EncryptedPEM),
		JWK = jose_jwk:from_der(Password, EncryptedDER),
		{_, PEM} = jose_jwk:to_pem(JWK),
		nomatch = binary:match(EncryptedPEM, binary:part(PEM, 30, 40))
	end, ?ALGS).

kty_from_der_and_to_der(Config) ->
	ct_property_test:quickcheck(
		jose_jwk_kty_akp_mldsa_props:prop_from_der_and_to_der(),
		Config).

kty_from_map_and_to_map(Config) ->
	ct_property_test:quickcheck(
		jose_jwk_kty_akp_mldsa_props:prop_from_map_and_to_map(),
		Config).

kty_from_pem_and_to_pem(Config) ->
	ct_property_test:quickcheck(
		jose_jwk_kty_akp_mldsa_props:prop_from_pem_and_to_pem(),
		Config).

kty_sign_and_verify(Config) ->
	ct_property_test:quickcheck(
		jose_jwk_kty_akp_mldsa_props:prop_sign_and_verify(),
		Config).

alg_sign_and_verify(Config) ->
	ct_property_test:quickcheck(
		jose_jws_alg_mldsa_props:prop_sign_and_verify(),
		Config).

%%====================================================================
%% Tests: unsupported
%%====================================================================

unsupported_supports(_Config) ->
	jose_mldsa_unsupported = jose:mldsa_module(),
	[{jwe, _, _, _}, {jwk, {kty, KTYs}, _}, {jws, {alg, ALGs}}] = jose_jwa:supports(),
	false = lists:member(<<"AKP">>, KTYs),
	?ALGS = ?ALGS -- ALGs,
	ok.

% Keys are still parsed; operations report that they are not supported.
unsupported_operations(Config) ->
	lists:foreach(fun(ALG) ->
		JWK = jose_jwk:from_map(rfc9964_jwk_map(ALG, Config)),
		JWS = rfc9964_jws(ALG, Config),
		ok = must_raise(operation_not_supported, fun() -> jose_jws:verify(JWK, JWS) end),
		ok = must_raise(operation_not_supported, fun() -> jose_jwk:sign(<<"payload">>, JWK) end),
		ok = must_raise(operation_not_supported, fun() -> jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode)}) end)
	end, ?ALGS).

% A private key cannot be imported, since its public key is derived from the
% seed. The reason of the error, or the exception that `public_key' raises
% for the forms it cannot decode, is never a key.
unsupported_pem_private(Config) ->
	lists:foreach(fun(File) ->
		try jose_jwk:from_pem_file(data_file(File, Config)) of
			{error, {mldsa_not_supported, mldsa44}} ->
				ok;
			{error, {mldsa_seed_required, mldsa44}} ->
				ok;
			Other ->
				ct:fail({expected_error, File, element(1, Other)})
		catch
			error:_ ->
				ok
		end
	end, ["pem/ml-dsa-44-seed.pem", "pem/ml-dsa-44-both.pem", "pem/ml-dsa-44-expanded.pem"]),
	{error, {mldsa_not_supported, mldsa44}} = jose_jwk:from_key({'ML-DSAPrivateKey', mldsa44, <<0:256>>, <<>>}),
	{error, {mldsa_seed_required, mldsa44}} = jose_jwk:from_key({'ML-DSAPrivateKey', mldsa44, <<>>, <<0:8>>}),
	ok.

%%%-------------------------------------------------------------------
%%% Internal functions
%%%-------------------------------------------------------------------

%% @private
data_file(File, Config) ->
	filename:join([?config(data_dir, Config), File]).

%% @private
extend(Base64URL) ->
	jose_jwa_base64url:encode(<<(jose_jwa_base64url:decode(Base64URL))/binary, 0>>).

%% @private
must_not_verify(Fun) ->
	try Fun() of
		{false, _, _} ->
			ok;
		{error, _} ->
			ok;
		Other ->
			ct:fail({expected_verification_failure, Other})
	catch
		error:_ ->
			ok
	end.

%% @private
must_raise(Fun) ->
	try Fun() of
		Result ->
			ct:fail({expected_error, Result})
	catch
		error:_ ->
			ok
	end.

%% @private
must_raise(Reason, Fun) ->
	try Fun() of
		Result ->
			ct:fail({expected_error, Reason, Result})
	catch
		error:Reason ->
			ok
	end.

%% @private
rfc9964_file(ALG, Extension) ->
	"rfc9964/" ++ string:lowercase(binary_to_list(ALG)) ++ Extension.

%% @private
rfc9964_jwk(ALG, Config) ->
	jose_jwk:from_map(maps:remove(<<"kid">>, rfc9964_jwk_map(ALG, Config))).

%% @private
rfc9964_jwk_map(ALG, Config) ->
	{ok, Binary} = file:read_file(data_file(rfc9964_file(ALG, ".jwk+json"), Config)),
	jose:decode(Binary).

%% @private
rfc9964_jws(ALG, Config) ->
	{ok, Binary} = file:read_file(data_file(rfc9964_file(ALG, ".jws"), Config)),
	string:trim(Binary).

%% @private
truncate(Base64URL) ->
	Binary = jose_jwa_base64url:decode(Base64URL),
	jose_jwa_base64url:encode(binary:part(Binary, 0, byte_size(Binary) - 1)).
