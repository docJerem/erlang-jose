%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% @doc ML-DSA backed by the `crypto' application.
%%%
%%% Requires Erlang/OTP 29.2 or later, built against OpenSSL 3.5 or
%%% later: this is the first release where `crypto' derives the public
%%% key from the 32-byte seed.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(jose_mldsa_crypto).

-behaviour(jose_mldsa).

%% jose_mldsa callbacks
-export([keypair/1]).
-export([keypair/2]).
-export([seed_to_public/2]).
-export([seed_to_expanded/2]).
-export([sign/3]).
-export([verify/4]).

%% The ML-DSA key types and the `{seed, Seed}' key form are unknown to
%% the `crypto' specs of older Erlang/OTP releases.
-dialyzer({nowarn_function, [generate_key/2, sign/3, verify/4]}).

%%====================================================================
%% jose_mldsa callbacks
%%====================================================================

keypair(ParameterSet) ->
	keypair(ParameterSet, crypto:strong_rand_bytes(32)).

keypair(ParameterSet, Seed = <<_:32/binary>>) ->
	{PublicKey, _ExpandedKey} = generate_key(ParameterSet, Seed),
	{PublicKey, Seed}.

seed_to_public(ParameterSet, Seed = <<_:32/binary>>) ->
	{PublicKey, _ExpandedKey} = generate_key(ParameterSet, Seed),
	PublicKey.

seed_to_expanded(ParameterSet, Seed = <<_:32/binary>>) ->
	{_PublicKey, ExpandedKey} = generate_key(ParameterSet, Seed),
	ExpandedKey.

sign(ParameterSet, Message, Seed = <<_:32/binary>>) when is_binary(Message) ->
	%% The digest type must be `none': pure ML-DSA signs the message itself.
	crypto:sign(type(ParameterSet), none, Message, {seed, Seed}).

verify(ParameterSet, Signature, Message, PublicKey)
		when is_binary(Signature)
		andalso is_binary(Message)
		andalso is_binary(PublicKey) ->
	%% FIPS 204, Section 3.6.2: reject a public key or a signature whose
	%% length is not exactly the one of the parameter set. `crypto' raises
	%% on a public key of the wrong size, so it is checked here first.
	case
		byte_size(PublicKey) =:= jose_mldsa:publickeybytes(ParameterSet)
		andalso byte_size(Signature) =:= jose_mldsa:signaturebytes(ParameterSet)
	of
		true ->
			try crypto:verify(type(ParameterSet), none, Message, Signature, PublicKey) of
				true ->
					true;
				_ ->
					false
			catch
				_:_ ->
					false
			end;
		false ->
			false
	end.

%%%-------------------------------------------------------------------
%%% Internal functions
%%%-------------------------------------------------------------------

%% @private
generate_key(ParameterSet, Seed) ->
	crypto:generate_key(type(ParameterSet), [], {seed, Seed}).

%% @private
type('ML-DSA-44') -> mldsa44;
type('ML-DSA-65') -> mldsa65;
type('ML-DSA-87') -> mldsa87.
