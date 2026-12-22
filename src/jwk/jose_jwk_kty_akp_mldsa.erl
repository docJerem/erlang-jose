%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% @doc ML-DSA keys for JOSE as specified by RFC 9964: key type `AKP'
%%% ("Algorithm Key Pair") with `alg' `ML-DSA-44', `ML-DSA-65' or
%%% `ML-DSA-87'.
%%%
%%% Unlike the other key types, `alg' is a parameter of the key itself:
%%% it is required, it is part of the JWK Thumbprint and a key can only
%%% be used with its own algorithm.
%%%
%%% The private key is the 32-byte seed. The expanded private key of
%%% FIPS 204 is never stored nor serialized.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(jose_jwk_kty_akp_mldsa).
-behaviour(jose_jwk).
-behaviour(jose_jwk_kty).
-behaviour(jose_jwk_use_sig).

%% jose_jwk callbacks
-export([from_map/1]).
-export([to_key/1]).
-export([to_map/2]).
-export([to_public_map/2]).
-export([to_thumbprint_map/2]).
%% jose_jwk_kty callbacks
-export([generate_key/1]).
-export([generate_key/2]).
-export([key_encryptor/3]).
%% jose_jwk_use_sig callbacks
-export([sign/3]).
-export([signer/2]).
-export([verifier/2]).
-export([verify/4]).

%% API
-export([from_der/1]).
-export([from_der/2]).
-export([from_key/1]).
-export([from_pem/1]).
-export([from_pem/2]).
-export([to_der/1]).
-export([to_der/2]).
-export([to_pem/1]).
-export([to_pem/2]).

%% Macros
-define(seedbytes, 32).
-define(is_parameter_set(P), (P =:= 'ML-DSA-44' orelse P =:= 'ML-DSA-65' orelse P =:= 'ML-DSA-87')).

%% Types
-type publickey() :: {jose_mldsa:parameter_set(), jose_mldsa:public_key()}.
-type secretkey() :: {jose_mldsa:parameter_set(), jose_mldsa:public_key(), jose_mldsa:seed()}.
-type key() :: publickey() | secretkey().

-export_type([key/0]).

%%====================================================================
%% jose_jwk callbacks
%%====================================================================

from_map(F = #{ <<"kty">> := <<"AKP">>, <<"alg">> := ALG, <<"pub">> := Pub, <<"priv">> := Priv }) ->
	ParameterSet = parameter_set_from_binary(ALG),
	PK = decode_public(ParameterSet, Pub),
	<< Seed:?seedbytes/binary >> = jose_jwa_base64url:decode(Priv),
	%% "pub" must be the public key of the seed: it is what the JWK Thumbprint
	%% covers and what the signatures are verified with. Without an ML-DSA
	%% provider this cannot be checked, and the key cannot sign either.
	case (not jose_mldsa:is_supported()) orelse jose_mldsa:seed_to_public(ParameterSet, Seed) =:= PK of
		true ->
			{{ParameterSet, PK, Seed}, maps:without([<<"alg">>, <<"kty">>, <<"priv">>, <<"pub">>], F)};
		false ->
			erlang:error({inconsistent_mldsa_private_key, ParameterSet})
	end;
from_map(F = #{ <<"kty">> := <<"AKP">>, <<"alg">> := ALG, <<"pub">> := Pub }) ->
	ParameterSet = parameter_set_from_binary(ALG),
	PK = decode_public(ParameterSet, Pub),
	{{ParameterSet, PK}, maps:without([<<"alg">>, <<"kty">>, <<"pub">>], F)}.

%% The keys are the `ML-DSAPublicKey' and `ML-DSAPrivateKey' records of the
%% `public_key' application (Erlang/OTP 28.1 or later). They are written as
%% tuples so that this module still compiles on older releases. A private key
%% only carries the seed.
to_key({ParameterSet, PK}) ->
	{'ML-DSAPublicKey', type(ParameterSet), PK};
to_key({ParameterSet, _PK, Seed = << _:?seedbytes/binary >>}) ->
	{'ML-DSAPrivateKey', type(ParameterSet), Seed, <<>>}.

to_map({ParameterSet, PK}, F) when ?is_parameter_set(ParameterSet) ->
	F#{
		<<"alg">> => atom_to_binary(ParameterSet, unicode),
		<<"kty">> => <<"AKP">>,
		<<"pub">> => jose_jwa_base64url:encode(PK)
	};
to_map({ParameterSet, PK, Seed = << _:?seedbytes/binary >>}, F) when ?is_parameter_set(ParameterSet) ->
	F#{
		<<"alg">> => atom_to_binary(ParameterSet, unicode),
		<<"kty">> => <<"AKP">>,
		<<"priv">> => jose_jwa_base64url:encode(Seed),
		<<"pub">> => jose_jwa_base64url:encode(PK)
	}.

to_public_map({ParameterSet, PK}, F) ->
	to_map({ParameterSet, PK}, F);
to_public_map({ParameterSet, PK, _Seed}, F) ->
	to_public_map({ParameterSet, PK}, F).

to_thumbprint_map(K, F) ->
	maps:with([<<"alg">>, <<"kty">>, <<"pub">>], to_public_map(K, F)).

%%====================================================================
%% jose_jwk_kty callbacks
%%====================================================================

generate_key({akp, ParameterSet}) when ?is_parameter_set(ParameterSet) ->
	{PK, Seed} = jose_mldsa:keypair(ParameterSet),
	{{ParameterSet, PK, Seed}, #{}};
generate_key({akp, ParameterSet, Seed = << _:?seedbytes/binary >>}) when ?is_parameter_set(ParameterSet) ->
	{PK, Seed} = jose_mldsa:keypair(ParameterSet, Seed),
	{{ParameterSet, PK, Seed}, #{}}.

generate_key({ParameterSet, _PK}, Fields) ->
	generate_key_like(ParameterSet, Fields);
generate_key({ParameterSet, _PK, _Seed}, Fields) ->
	generate_key_like(ParameterSet, Fields).

key_encryptor(KTY, Fields, Key) ->
	jose_jwk_kty:key_encryptor(KTY, Fields, Key).

%%====================================================================
%% jose_jwk_use_sig callbacks
%%====================================================================

%% The JWS `alg' must be the algorithm of the key.
sign(Message, ALG, {ALG, _PK, Seed = << _:?seedbytes/binary >>}) when ?is_parameter_set(ALG) ->
	jose_mldsa:sign(ALG, iolist_to_binary(Message), Seed).

signer({ParameterSet, _PK, _Seed}, _Fields) ->
	#{
		<<"alg">> => atom_to_binary(ParameterSet, unicode)
	}.

verifier({ParameterSet, _PK}, _Fields) ->
	[atom_to_binary(ParameterSet, unicode)];
verifier({ParameterSet, PK, _Seed}, Fields) ->
	verifier({ParameterSet, PK}, Fields).

verify(Message, ALG, Signature, {ParameterSet, PK, _Seed}) ->
	verify(Message, ALG, Signature, {ParameterSet, PK});
verify(Message, ALG, Signature, {ALG, PK}) when ?is_parameter_set(ALG) ->
	jose_mldsa:verify(ALG, iolist_to_binary(Signature), iolist_to_binary(Message), PK);
verify(_Message, ALG, _Signature, {ParameterSet, _PK})
		when ?is_parameter_set(ALG) andalso ?is_parameter_set(ParameterSet) ->
	%% A key is only valid for its own parameter set.
	false;
verify(_Message, _ALG, _Signature, {ParameterSet, _PK}) when ?is_parameter_set(ParameterSet) ->
	%% Nor for an algorithm of another family.
	false.

%%====================================================================
%% API functions
%%====================================================================

from_der(DERBinary) when is_binary(DERBinary) ->
	case jose_jwk_der:from_binary(DERBinary) of
		{?MODULE, {Key, Fields}} ->
			{Key, Fields}
	end.

from_der(Password, DERBinary) when is_binary(DERBinary) ->
	case jose_jwk_der:from_binary(Password, DERBinary) of
		{?MODULE, {Key, Fields}} ->
			{Key, Fields}
	end.

from_key({'ML-DSAPublicKey', Type, PK}) when is_binary(PK) ->
	ParameterSet = parameter_set_from_type(Type),
	PublicKeyBytes = jose_mldsa:publickeybytes(ParameterSet),
	<< _:PublicKeyBytes/binary >> = PK,
	{{ParameterSet, PK}, #{}};
from_key({'ML-DSAPrivateKey', Type, <<>>, ExpandedKey}) when is_binary(ExpandedKey) ->
	%% RFC 9964, Section 4: the private key of an "AKP" key is the seed, which
	%% cannot be recovered from the expanded key.
	{error, {mldsa_seed_required, Type}};
from_key(PrivateKey = {'ML-DSAPrivateKey', Type, << _:?seedbytes/binary >>, ExpandedKey}) when is_binary(ExpandedKey) ->
	%% Importing a private key derives its public key from the seed. Without
	%% an ML-DSA provider this is an error that does not carry the key.
	case jose_mldsa:is_supported() of
		true ->
			from_private_key(PrivateKey);
		false ->
			{error, {mldsa_not_supported, Type}}
	end.

from_pem(PEMBinary) when is_binary(PEMBinary) ->
	case jose_jwk_pem:from_binary(PEMBinary) of
		{?MODULE, {Key, Fields}} ->
			{Key, Fields};
		PEMError ->
			PEMError
	end.

from_pem(Password, PEMBinary) when is_binary(PEMBinary) ->
	case jose_jwk_pem:from_binary(Password, PEMBinary) of
		{?MODULE, {Key, Fields}} ->
			{Key, Fields};
		PEMError ->
			PEMError
	end.

to_der(Key = {_ParameterSet, _PK, _Seed}) ->
	jose_public_key:der_encode('PrivateKeyInfo', to_key(Key));
to_der(Key = {_ParameterSet, _PK}) ->
	{'SubjectPublicKeyInfo', DERBinary, not_encrypted} = jose_public_key:pem_entry_encode('SubjectPublicKeyInfo', to_key(Key)),
	DERBinary.

to_der(Password, Key = {_ParameterSet, _PK, _Seed}) ->
	jose_jwk_der:to_binary(Password, 'PrivateKeyInfo', to_key(Key));
to_der(_Password, Key = {_ParameterSet, _PK}) ->
	%% A public key is not encrypted.
	to_der(Key).

to_pem(Key = {_ParameterSet, _PK, _Seed}) ->
	PEMEntry = jose_public_key:pem_entry_encode('PrivateKeyInfo', to_key(Key)),
	jose_public_key:pem_encode([PEMEntry]);
to_pem(Key = {_ParameterSet, _PK}) ->
	PEMEntry = jose_public_key:pem_entry_encode('SubjectPublicKeyInfo', to_key(Key)),
	jose_public_key:pem_encode([PEMEntry]).

to_pem(Password, Key = {_ParameterSet, _PK, _Seed}) ->
	jose_jwk_pem:to_binary(Password, 'PrivateKeyInfo', to_key(Key));
to_pem(_Password, Key = {_ParameterSet, _PK}) ->
	%% A public key is not encrypted.
	to_pem(Key).

%%%-------------------------------------------------------------------
%%% Internal functions
%%%-------------------------------------------------------------------

%% @private
decode_public(ParameterSet, Pub) ->
	PublicKeyBytes = jose_mldsa:publickeybytes(ParameterSet),
	<< PK:PublicKeyBytes/binary >> = jose_jwa_base64url:decode(Pub),
	PK.

%% @private
generate_key_like(ParameterSet, Fields) ->
	{NewKTY, OtherFields} = generate_key({akp, ParameterSet}),
	{NewKTY, maps:merge(maps:remove(<<"kid">>, Fields), OtherFields)}.

%% @private
parameter_set_from_binary(<<"ML-DSA-44">>) -> 'ML-DSA-44';
parameter_set_from_binary(<<"ML-DSA-65">>) -> 'ML-DSA-65';
parameter_set_from_binary(<<"ML-DSA-87">>) -> 'ML-DSA-87'.

%% @private
from_private_key({'ML-DSAPrivateKey', Type, Seed, <<>>}) ->
	ParameterSet = parameter_set_from_type(Type),
	PK = jose_mldsa:seed_to_public(ParameterSet, Seed),
	{{ParameterSet, PK, Seed}, #{}};
from_private_key({'ML-DSAPrivateKey', Type, Seed, ExpandedKey}) ->
	%% RFC 9881, Section 6: when both the seed and the expanded key are
	%% present, the expanded key must be the one derived from the seed.
	ParameterSet = parameter_set_from_type(Type),
	case jose_jwa:constant_time_compare(jose_mldsa:seed_to_expanded(ParameterSet, Seed), ExpandedKey) of
		true ->
			from_private_key({'ML-DSAPrivateKey', Type, Seed, <<>>});
		false ->
			{error, {inconsistent_mldsa_private_key, Type}}
	end.

%% @private
parameter_set_from_type(mldsa44) -> 'ML-DSA-44';
parameter_set_from_type(mldsa65) -> 'ML-DSA-65';
parameter_set_from_type(mldsa87) -> 'ML-DSA-87'.

%% @private
type('ML-DSA-44') -> mldsa44;
type('ML-DSA-65') -> mldsa65;
type('ML-DSA-87') -> mldsa87.
