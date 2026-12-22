%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
-module(jose_jws_alg_mldsa_props).

-include_lib("proper/include/proper.hrl").

% -compile(export_all).

base64url_binary() ->
	?LET(Binary,
		binary(),
		jose_jwa_base64url:encode(Binary)).

binary_map() ->
	?LET(List,
		list({base64url_binary(), base64url_binary()}),
		maps:from_list(List)).

alg() ->
	oneof([
		<<"ML-DSA-44">>,
		<<"ML-DSA-65">>,
		<<"ML-DSA-87">>
	]).

opt_map() ->
	oneof([
		#{},
		#{ <<"b64">> => true  },
		#{ <<"b64">> => false }
	]).

jwk_jws_maps() ->
	?LET({ALG, Seed, Opts},
		{alg(), binary(32), opt_map()},
		begin
			JWKSigner = jose_jwk:generate_key({akp, binary_to_atom(ALG, unicode), Seed}),
			JWKVerifier = jose_jwk:to_public(JWKSigner),
			JWSMap = maps:merge(Opts, #{
				<<"alg">> => ALG
			}),
			{JWKSigner, JWKVerifier, JWSMap}
		end).

jwk_jws_gen() ->
	?LET({JWKSigner, JWKVerifier, JWSMap},
		jwk_jws_maps(),
		{JWKSigner, JWKVerifier, jose_jws:from_map(JWSMap)}).

prop_from_map_and_to_map() ->
	?FORALL(JWSMap,
		?LET({ALG, Opts, Extras},
			{alg(), opt_map(), binary_map()},
			maps:merge(maps:merge(Extras, Opts), #{ <<"alg">> => ALG })),
		begin
			JWS = jose_jws:from_map(JWSMap),
			JWSMap =:= element(2, jose_jws:to_map(JWS))
		end).

prop_sign_and_verify() ->
	?FORALL({{JWKSigner, JWKVerifier, JWS}, Message},
		{jwk_jws_gen(), binary()},
		begin
			Signed = jose_jws:sign(JWKSigner, Message, JWS),
			CompactSigned = jose_jws:compact(Signed),
			{true, Message, JWS} =:= jose_jws:verify(JWKVerifier, Signed)
			andalso {true, Message, JWS} =:= jose_jws:verify(JWKVerifier, CompactSigned)
		end).
