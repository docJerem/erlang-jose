%% -*- mode: erlang; tab-width: 4; indent-tabs-mode: 1; st-rulers: [70] -*-
%% vim: ts=4 sw=4 ft=erlang noet
%%%-------------------------------------------------------------------
%%% @doc ML-DSA signatures for JWS as specified by RFC 9964.
%%%
%%% @end
%%%-------------------------------------------------------------------
-module(jose_jws_alg_mldsa).
-behaviour(jose_jws).
-behaviour(jose_jws_alg).

-include("jose_jwk.hrl").

%% jose_jws callbacks
-export([from_map/1]).
-export([to_map/2]).
%% jose_jws_alg callbacks
-export([generate_key/2]).
-export([sign/3]).
-export([verify/4]).

%% Types
-type alg() :: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'.

-export_type([alg/0]).

%%====================================================================
%% jose_jws callbacks
%%====================================================================

from_map(F = #{ <<"alg">> := <<"ML-DSA-44">> }) ->
	{'ML-DSA-44', maps:remove(<<"alg">>, F)};
from_map(F = #{ <<"alg">> := <<"ML-DSA-65">> }) ->
	{'ML-DSA-65', maps:remove(<<"alg">>, F)};
from_map(F = #{ <<"alg">> := <<"ML-DSA-87">> }) ->
	{'ML-DSA-87', maps:remove(<<"alg">>, F)}.

to_map('ML-DSA-44', F) ->
	F#{ <<"alg">> => <<"ML-DSA-44">> };
to_map('ML-DSA-65', F) ->
	F#{ <<"alg">> => <<"ML-DSA-65">> };
to_map('ML-DSA-87', F) ->
	F#{ <<"alg">> => <<"ML-DSA-87">> }.

%%====================================================================
%% jose_jws_alg callbacks
%%====================================================================

generate_key(ALG, _Fields)
		when ALG =:= 'ML-DSA-44'
		orelse ALG =:= 'ML-DSA-65'
		orelse ALG =:= 'ML-DSA-87' ->
	jose_jws_alg:generate_key({akp, ALG}, atom_to_binary(ALG, unicode)).

sign(#jose_jwk{kty={KTYModule, KTY}}, Message, ALG) ->
	KTYModule:sign(Message, ALG, KTY).

verify(#jose_jwk{kty={KTYModule, KTY}}, Message, Signature, ALG) ->
	KTYModule:verify(Message, ALG, Signature, KTY).
