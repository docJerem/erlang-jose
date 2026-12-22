%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
-module(jose_jwk_kty_akp_mldsa_props).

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

parameter_set() ->
	oneof(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']).

seed() ->
	binary(32).

type('ML-DSA-44') -> mldsa44;
type('ML-DSA-65') -> mldsa65;
type('ML-DSA-87') -> mldsa87.

jwk_map() ->
	?LET({ParameterSet, Seed},
		{parameter_set(), seed()},
		begin
			{PK, Seed} = jose_mldsa:keypair(ParameterSet, Seed),
			JWK = jose_jwk:generate_key({akp, ParameterSet, Seed}),
			{_, JWKMap} = jose_jwk:to_map(JWK),
			{{ParameterSet, PK, Seed}, JWKMap}
		end).

jwk_gen() ->
	?LET({Key, JWKMap},
		jwk_map(),
		{Key, jose_jwk:from_map(JWKMap)}).

prop_from_der_and_to_der() ->
	?FORALL({_Key, PrivateJWK},
		jwk_gen(),
		begin
			PrivateDER = element(2, jose_jwk:to_der(PrivateJWK)),
			PublicJWK = jose_jwk:to_public(PrivateJWK),
			PublicDER = element(2, jose_jwk:to_der(PublicJWK)),
			PrivateJWK =:= jose_jwk:from_der(PrivateDER)
			andalso PublicJWK =:= jose_jwk:from_der(PublicDER)
		end).

prop_from_map_and_to_map() ->
	?FORALL({{ParameterSet, PK, Seed}, PrivateJWKMap},
		?LET({{Key, JWKMap}, Extras},
			{jwk_map(), binary_map()},
			{Key, maps:merge(Extras, JWKMap)}),
		begin
			ALG = atom_to_binary(ParameterSet, unicode),
			PrivateJWK = jose_jwk:from_map(PrivateJWKMap),
			PublicJWK = jose_jwk:to_public(PrivateJWK),
			PublicJWKMap = element(2, jose_jwk:to_map(PublicJWK)),
			PublicThumbprint = jose_jwk:thumbprint(PublicJWK),
			PrivateJWKMap =:= element(2, jose_jwk:to_map(PrivateJWK))
			andalso ALG =:= maps:get(<<"alg">>, PrivateJWKMap)
			andalso jose_jwa_base64url:encode(Seed) =:= maps:get(<<"priv">>, PrivateJWKMap)
			andalso jose_jwa_base64url:encode(PK) =:= maps:get(<<"pub">>, PrivateJWKMap)
			andalso false =:= maps:is_key(<<"priv">>, PublicJWKMap)
			andalso PublicJWKMap =:= element(2, jose_jwk:to_public_map(PrivateJWK))
			andalso PublicThumbprint =:= jose_jwk:thumbprint(PrivateJWK)
			andalso {'ML-DSAPrivateKey', type(ParameterSet), Seed, <<>>} =:= element(2, jose_jwk:to_key(PrivateJWK))
			andalso {'ML-DSAPublicKey', type(ParameterSet), PK} =:= element(2, jose_jwk:to_public_key(PrivateJWK))
		end).

prop_from_pem_and_to_pem() ->
	?FORALL({_Key, PrivateJWK},
		jwk_gen(),
		begin
			PrivatePEM = element(2, jose_jwk:to_pem(PrivateJWK)),
			PublicJWK = jose_jwk:to_public(PrivateJWK),
			PublicPEM = element(2, jose_jwk:to_pem(PublicJWK)),
			PrivateJWK =:= jose_jwk:from_pem(PrivatePEM)
			andalso PublicJWK =:= jose_jwk:from_pem(PublicPEM)
		end).

prop_sign_and_verify() ->
	?FORALL({_Key, JWK, Message},
		?LET({Key, JWK},
			jwk_gen(),
			{Key, JWK, binary()}),
		begin
			Signed = jose_jwk:sign(Message, JWK),
			CompactSigned = jose_jws:compact(Signed),
			Verified = {_, _, JWS} = jose_jwk:verify(Signed, JWK),
			{true, Message, JWS} =:= Verified
			andalso {true, Message, JWS} =:= jose_jwk:verify(CompactSigned, JWK)
			andalso {true, Message, JWS} =:= jose_jwk:verify(CompactSigned, jose_jwk:to_public(JWK))
		end).
