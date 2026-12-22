%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% @doc ML-DSA (FIPS 204) as used by RFC 9964: pure ML-DSA with an
%%% empty context string. The private key is always the 32-byte seed.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(jose_mldsa).

%% Types
-type parameter_set() :: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'.
-type public_key() :: binary().
-type seed() :: <<_:256>>.
-type message() :: binary().
-type signature() :: binary().
-type maybe_invalid_signature() :: binary().

-export_type([
	parameter_set/0,
	public_key/0,
	seed/0,
	message/0,
	signature/0,
	maybe_invalid_signature/0
]).

-callback keypair(ParameterSet::parameter_set()) -> {PublicKey::public_key(), Seed::seed()}.
-callback keypair(ParameterSet::parameter_set(), Seed::seed()) -> {PublicKey::public_key(), Seed::seed()}.
-callback seed_to_public(ParameterSet::parameter_set(), Seed::seed()) -> PublicKey::public_key().
-callback seed_to_expanded(ParameterSet::parameter_set(), Seed::seed()) -> ExpandedKey::binary().
-callback sign(ParameterSet::parameter_set(), Message::message(), Seed::seed()) -> Signature::signature().
-callback verify(ParameterSet::parameter_set(), Signature::maybe_invalid_signature(), Message::message(), PublicKey::public_key()) -> boolean().

%% jose_mldsa callbacks
-export([keypair/1]).
-export([keypair/2]).
-export([seed_to_public/2]).
-export([seed_to_expanded/2]).
-export([sign/3]).
-export([verify/4]).
%% API
-export([is_supported/0]).
-export([parameter_sets/0]).
-export([publickeybytes/1]).
-export([signaturebytes/1]).

%% Macros
-define(JOSE_MLDSA, (jose:mldsa_module())).

%%====================================================================
%% jose_mldsa callbacks
%%====================================================================

-spec keypair(parameter_set()) -> {public_key(), seed()}.
keypair(ParameterSet) ->
	?JOSE_MLDSA:keypair(ParameterSet).

-spec keypair(parameter_set(), seed()) -> {public_key(), seed()}.
keypair(ParameterSet, Seed) ->
	?JOSE_MLDSA:keypair(ParameterSet, Seed).

-spec seed_to_public(parameter_set(), seed()) -> public_key().
seed_to_public(ParameterSet, Seed) ->
	?JOSE_MLDSA:seed_to_public(ParameterSet, Seed).

-spec seed_to_expanded(parameter_set(), seed()) -> binary().
seed_to_expanded(ParameterSet, Seed) ->
	?JOSE_MLDSA:seed_to_expanded(ParameterSet, Seed).

-spec sign(parameter_set(), message(), seed()) -> signature().
sign(ParameterSet, Message, Seed) ->
	?JOSE_MLDSA:sign(ParameterSet, Message, Seed).

-spec verify(parameter_set(), maybe_invalid_signature(), message(), public_key()) -> boolean().
verify(ParameterSet, Signature, Message, PublicKey) ->
	?JOSE_MLDSA:verify(ParameterSet, Signature, Message, PublicKey).

%%====================================================================
%% API functions
%%====================================================================

-spec is_supported() -> boolean().
is_supported() ->
	?JOSE_MLDSA =/= jose_mldsa_unsupported.

-spec parameter_sets() -> [parameter_set()].
parameter_sets() ->
	['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].

-spec publickeybytes(parameter_set()) -> pos_integer().
publickeybytes('ML-DSA-44') -> 1312;
publickeybytes('ML-DSA-65') -> 1952;
publickeybytes('ML-DSA-87') -> 2592.

-spec signaturebytes(parameter_set()) -> pos_integer().
signaturebytes('ML-DSA-44') -> 2420;
signaturebytes('ML-DSA-65') -> 3309;
signaturebytes('ML-DSA-87') -> 4627.
