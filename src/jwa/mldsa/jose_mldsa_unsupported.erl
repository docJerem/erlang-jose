%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% @doc Selected when no ML-DSA provider is available. There is no
%%% pure Erlang implementation of ML-DSA.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(jose_mldsa_unsupported).

-behaviour(jose_mldsa).

%% jose_mldsa callbacks
-export([keypair/1]).
-export([keypair/2]).
-export([seed_to_public/2]).
-export([seed_to_expanded/2]).
-export([sign/3]).
-export([verify/4]).

%% Macros
-define(unsupported, erlang:error(operation_not_supported)).

%%====================================================================
%% jose_mldsa callbacks
%%====================================================================

keypair(_ParameterSet) ->
	?unsupported.

keypair(_ParameterSet, _Seed) ->
	?unsupported.

seed_to_public(_ParameterSet, _Seed) ->
	?unsupported.

seed_to_expanded(_ParameterSet, _Seed) ->
	?unsupported.

sign(_ParameterSet, _Message, _Seed) ->
	?unsupported.

verify(_ParameterSet, _Signature, _Message, _PublicKey) ->
	?unsupported.
