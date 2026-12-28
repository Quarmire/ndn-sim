//! The cases, in study order: the use cases (`c1`…`c4`, `c8`, `c9`), with slice 3's large
//! data (`h1`, `h10`) beside them and slice 5's keys over time (`k1`…`k10`: an expired
//! certificate, a backdated version, exact re-admission, a late revocation, a renewal, a
//! recovery, and from its
//! security review a cut bounded by the loss, a lapsed guest, other bytes at a name in the cut,
//! a revoked issuer) beside theirs (c3), the items left open after the model's fixes
//! (`o1`…`o5`), the slice-2 security review (`r1`, `r4`, `r5`, `r7`: the concurrent
//! share its merge must keep, other bytes at a seq a removal cut kept — with round 3's removal
//! that outlasts a later revision signed without it (`r7`) —, and slice 6's
//! substrate for apps that write registers (the built-in newest-wins rule) in folders
//! (`f1`: a folder's members record;
//! `i1`…`i13`: joining a folder by a code;
//! `n1`, `n2`: people named by their keys, adopting each other by name alone, and members of
//! one folder reading each other), and round 5's
//! batching (`d8`: a burst of puts, each stored as one batch, arriving in
//! order and surviving a restart; `m1`: a Puts entry of 32 paths applied, superseded per path
//! and withdrawn as one act; `l1`: a path's history walked back by `earlier` and read by
//! `kept_entry`, a superseded value in pieces fetched only when asked), round 11's durability
//! under a crash (`d9`…`d16`: a crash
//! between a put and its flush never re-signs a seq a peer saw, or returns the entries whole
//! from a reachable peer, or signs the hole when none is reachable; a restored old image is
//! detected; a killed process loses nothing; a failing disk refuses puts past the reservation;
//! a durable put survives; a members operation is not shown before its flush), and round 9's
//! two ends of a grant
//! (`i22`…`i24`: the joiner's list of joined folders follows the members record, the joiner holds
//! a grant for the inviter that the record re-derives, and mutual invitations make an inviter's
//! entry and a mirror entry that end one by one), and round 10's short introduction code (`i25`,
//! `i26`: a short line of a device name, an address and twenty words joins with one first-contact
//! dial and a fetched hint record while the compact full link and the old words fetch none, and
//! a mistyped, miscounted, unanswered, altered, closed or expired line is refused saying why),
//! and round 11's chain, fold and grants of the log (`q1`…`q6`: two packets at one name from a
//! copied key, a removal that keeps exactly the chain ancestors of its tip, the membership fold
//! applied in three arrival orders, a cold device that asks for nothing inside a declared gap,
//! the epoch repair after two concurrent removals, and a new device's grant of the epoch key),
//! and the channels (`c19`…`c22`, over `ndn-heap`'s live channels through the forwarders' side
//! tables: a signed checkpoint exposes a forgery by a member holding the channel key, with
//! evidence against its link, and a lost frame is no forgery (`c19`); what such a member cannot
//! forge: a session, another session's frame under this channel's id, a checkpoint (`c20`,
//! which stands where the design's e3 row says "c3"; `c3` itself is the stolen-key case);
//! `Verified` is never given a frame no checkpoint lists (`c21`); two receivers behind a relay
//! cost the sender's link one copy of each frame (`c22`); the cases ported from the retired
//! signals: members' live messages reach each other, newest per path, once, attributed to the
//! sender's device (`c23`, from `e1`); a stranger's ask is refused saying why, a frame made
//! without the key does not open, a reader receives and cannot emit (`c24`, from `e2`); a frame
//! sent again is refused as replayed (`c26`, from `e4`); a removed member and a revoked key are
//! stopped (`c27`, from `e5`); a relay sees only ciphertext (`c28`, replacing `e6`); no store
//! keeps a channel packet (`c29`, from `e7`); the newest per path under loss, duplicates and
//! reordering (`c30`, from `e8`); live edits end in one commit (`c31`, from `e9`); four senders
//! at 60 Hz (`c32`, from `e10`); a member's flood of asks does not keep a genuine receiver out
//! (`c34`, replacing `e12`); a flood of frames that do not authenticate starves none (`c35`,
//! from `e13`); a frame at the largest sequences stops nothing (`c37`, from `e15`); a revoked
//! issuer ends the session held of its key (`c38`, from `e16`); a space and a path named as long
//! as they go (`c39`, replacing `e17`); and a sender restarted with its clock stepped back, and
//! a crash loop with a corrected clock, need nothing durable (`c40`, `c41`, from `e18`, `e19`).
//! `e3` has no case of its own: `c19` and `c20` assert it; `e11` and `e14` have none (a
//! member's Data under another sender's name never reaches a side table, and the route-id squat
//! and the caps are engine and heap unit tests), and `c33` and `c36` are unused).
//! The attach cases (`c43`–`c45`, over `ndn-heap`'s attach codec, which needs no network): every
//! record of delegated channels is read and written as the specification's octets (`c43`), a
//! record is read by its table, so a skippable unknown field is dropped and a critical unknown
//! one, a foreign, repeated or missing field, a record of the wrong length and a retired type are
//! refused (`c44`), and each value the tables bound is accepted at its limit and refused past it
//! (`c45`). What needs a link, a ring or a holder is `ndn-heap`'s own tests (heap.md 13.10).
//! The pairing cases (`c46`–`c52`, over `ndn-namespace`'s pairing code; the first four need no
//! network): a fixed secret and anchor make the golden code, hint token and invite token (`c46`),
//! the CA's `PairHint` and its signed Data are the golden octets and read by their table (`c47`),
//! the gone mark is for each reason (`c48`), a corpus of bad records is refused at the first check
//! of the joiner's order (`c49`), a code's token is redeemed once by the implementation's own
//! CA (`c50`), after a pairing `ca/issued-list` names each key's one state with its signed instant
//! and no `revoked` boolean (`c51`), and no `ca/invite-list` entry carries a token (`c52`). The
//! joiner's dials and enrolment are `ndn-namespace`'s own tests.
//! The object cases (`ob1`…`ob10`, `fng1`, `fng2`, `fng4`, over `ndn-object`'s
//! [`Objects`](crate::objects::Objects), SHAPES-DATA-CORE §13.2; heap's open items hold `o1`…`o5`): any
//! Data by its exact name (`ob1`), other bytes at a version Name kept as evidence (`ob2`), a
//! version refused for a digest or a keyword that does not match (`ob3`, `ob3b`), offline puts
//! (`ob4`), a kill keeping what put returned (`ob5`), a restored image learning it was rolled
//! back (`ob6`), a stranger serving pieces (`ob7`), a lazy fetch (`ob8`), a batch all or none
//! (`ob9`), a forgotten version served by others only (`ob10`), and file-ng's backend contract
//! on its own names: versions by full name (`fng1`), chunks by digest against a tampering holder
//! (`fng2`), forgetting and fetching again (`fng4`).
//! Each file states the story, the devices, and the invariant it asserts.
//!
//! Six cases of the earlier two-implementation suite (`p2`, `r2`, `r3`, `r6`, `f3`, `f4`) drove
//! the removed `ndn-data` crate's own collections and audiences, and left with it. The cases are
//! written over the neutral `Spaces` trait and import their kit from [`kit`].

use crate::case::Case;

mod ac10_relabelled_key_packet;
mod ac11_same_readers_new_key;
mod ac12_reader_revokes_a_device;
mod ac13_owner_rekeys_on_revocation;
mod ac14_agree_opens_no_key_packet;
mod ac1_no_reader_opens_nothing;
mod ac2_removed_reader;
mod ac3_relay_opens_nothing;
mod ac4_thousand_sealed_one_list;
mod ac5_new_device_by_grant;
mod ac6_moved_ciphertext;
mod ac7_history_for_a_new_reader;
mod ac8_who_serves_key_packets;
mod ac9_tags_link_nothing;
mod ac_kit;
mod attach_kit;
mod c01_offline_notes;
mod c02_removed_offline;
mod c03_stolen_key;
mod c04_lens_seal;
mod c08_nested_summaries;
mod c09_family_chat;
mod c19_checkpoint_exposes_forgery;
mod c20_forged_forms_refused;
mod c21_verified_never_unlisted;
mod c22_channel_fan_out;
mod c23_live_reach;
mod c24_stranger_takes_no_part;
mod c26_replayed_frame_refused;
mod c27_removal_rekeys;
mod c28_relay_sees_ciphertext;
mod c29_no_store_keeps_a_frame;
mod c30_latest_under_loss;
mod c31_live_edits_one_commit;
mod c32_sixty_hertz;
mod c34_ask_flood;
mod c35_forged_flood_starves_nothing;
mod c37_last_sequence;
mod c38_revoked_issuer;
mod c39_long_names;
mod c40_clock_stepped_back;
mod c41_clock_not_ratcheted;
mod c42_own_emission_in_own_get;
mod c43_attach_records;
mod c44_attach_records_by_their_tables;
mod c45_attach_values_in_bounds;
mod c46_pair_code_derivations;
mod c47_pair_hint_octets;
mod c48_pair_gone_octets;
mod c49_pair_refusal_order;
mod c50_pair_one_use;
mod c51_issued_list_states;
mod c52_invite_list_no_token;
mod chain_kit;
mod channel_kit;
mod channel_ledger;
mod d10_crash_peer_returns_entries;
mod d11_no_peer_hole_is_signed;
mod d12_restored_image_rolled_back;
mod d13_kill_nine_loses_nothing;
mod d14_failed_flush_refuses_puts;
mod d15_durable_put_survives;
mod d16_members_op_waits_for_flush;
mod d8_batched_burst;
mod d9_crash_between_put_and_flush;
mod durability;
mod f1_folder_members;
mod fng1_versions_by_full_name;
mod fng2_chunks_by_digest;
mod fng4_forget_and_fetch_again;
mod fng4r_forget_races_fetch;
mod fng5_unjudged_relay_judged_reader;
mod frame_tap;
mod h10_holder_serves_others;
mod h1_large_photo;
mod i10_removal_lasts;
mod i11_stranger_cannot_close;
mod i12_removed_elsewhere;
mod i13_close_keeps_answering;
mod i14_join_ready;
mod i15_grant_given_once;
mod i16_grant_follows_the_record;
mod i17_grant_follows_the_role;
mod i18_two_folders_one_person;
mod i19_person_let_go_takes_the_record;
mod i1_join_by_code;
mod i20_writers_who_never_met;
mod i21_let_go_member_invited_again;
mod i22_joiners_list_follows_the_record;
mod i23_joiner_holds_a_grant_for_the_inviter;
mod i24_mutual_invitations_two_folders;
mod i25_short_code_joins;
mod i26_short_code_refused;
mod i2_used_code;
mod i3_expired_code;
mod i4_wrong_tries;
mod i5_replayed_code;
mod i6_forged_ask;
mod i7_inviter_offline;
mod i8_overlapping_namespace;
mod i9_inviter_overlap;
mod k10_revoked_issuer;
mod k1_expired_key;
mod k2_backdated;
mod k3_exact_readmit;
mod k4_late_revocation;
mod k5_renewed_key;
mod k6_recovery_cut;
mod k7_bounded_cut;
mod k8_lapsed_guest;
mod k9_other_bytes;
pub mod kit;
mod l1_lazy_history;
mod m1_puts_one_act;
mod n1_named_by_key;
mod n2_members_read_each_other;
mod ndf_2_two_heads_one_winner;
mod ndf_6_members_and_withdrawal;
mod ndf_7_third_member_through_collection;
// Live data (refounding stage 6): `ch1`–`ch26`, `ndf_1`, `ndf_3`, `ndf_4`.
mod lv_changes;
mod lv_hostile;
mod lv_kept;
mod lv_kit;
mod lv_meeting;
// Joining by a code (refounding stage 6): `jn1`–`jn12`, `ndf_5`, `ndf_8`.
mod jn_hostile;
mod jn_joining;
mod jn_kit;
// Notices (refounding stage 5): `nt1`–`nt19` and `ndf_10`.
mod nt10_a_follower_killed_at_random;
mod nt11_restored_from_an_old_image;
mod nt12_a_key_packet_from_another_member;
mod nt13_what_a_removed_writer_left;
mod nt14_a_stolen_tablet_revoked;
mod nt15_told_once_of_each_change;
mod nt16_no_name_reaches_management;
mod nt17_a_poisoned_cache;
mod nt18_covering_vectors_for_ever;
mod nt19_a_restricted_app_hears_nothing;
mod nt1_forged_vectors_change_nothing;
mod nt2_back_after_a_thousand_writes;
mod nt3_idle_members_grow_quiet;
mod nt4_odd_notices_do_no_harm;
mod nt5_from_a_member_while_the_writer_is_away;
mod nt6_killed_before_it_announced;
mod nt7_every_member_holds_every_notice;
mod nt8_keeping_up;
mod nt9_by_name_or_by_group;
mod nt_kit;
mod o1_cut_recheck;
mod o2_readmit;
mod o3_many_writers;
mod o4_sustained_writes;
mod o5_lossy_sealed_folder;
mod ob10_forgotten_not_served;
mod ob11_lowest_ranked_keeps;
mod ob12_forged_answers_forget_nothing;
mod ob13_heads_forgets_values_only;
mod ob1_any_data_by_name;
mod ob2_equivocation_evidence;
mod ob3_bad_digest_refused;
mod ob3b_bad_kind_refused;
mod ob4_offline_puts;
mod ob5_kill_nine;
mod ob6_restored_image_rolled_back;
mod ob7_stranger_serves_pieces;
mod ob8_lazy_pieces;
mod ob9_batch_all_or_none;
mod ob_kit;
mod p1_put_never_waits;
mod pair_kit;
mod po10_stated_gap;
mod po11_cut_tip_values_forgotten;
mod po12_invalid_child_hides_nothing;
mod po13_owner_key_revoked_ratify;
mod po14_forged_hint;
mod po15_readmit_not_retroactive;
mod po16_removed_fresh_lane;
mod po17_abandoned_reservation;
mod po18_deep_proof_budget;
mod po19_self_made_policy;
mod po1_removed_offline;
mod po20_writer_signs_policy;
mod po21_unheard_revocation_not_merged;
mod po2_stolen_phone;
mod po3_concurrent_removals;
mod po4_three_heads_all_orders;
mod po5_expired_key_old_versions;
mod po6_unheld_policy_unproven;
mod po7_other_bytes_at_tip;
mod po8_readmit_from;
mod po9_sibling_fork_all_orders;
mod po_kit;
mod q10_forgotten_pieces;
mod q1_equivocation_evidence;
mod q2_chain_tip;
mod q3_fold_order;
mod q4_declared_voids;
mod q5_epoch_repair;
mod q6_grant;
mod r1_concurrent_shares;
mod r4_concurrent_add_remove;
mod r5_removal_cut_bytes;
mod r7_removal_across_revisions;
mod w1_folder_watch;

/// Every case, in study order.
pub const CASES: &[Case] = &[
    c01_offline_notes::CASE,
    c02_removed_offline::CASE,
    c03_stolen_key::CASE,
    k1_expired_key::CASE,
    k2_backdated::CASE,
    k3_exact_readmit::CASE,
    k4_late_revocation::CASE,
    k5_renewed_key::CASE,
    k6_recovery_cut::CASE,
    k7_bounded_cut::CASE,
    k8_lapsed_guest::CASE,
    k9_other_bytes::CASE,
    k10_revoked_issuer::CASE,
    c04_lens_seal::CASE,
    h1_large_photo::CASE,
    h10_holder_serves_others::CASE,
    c08_nested_summaries::CASE,
    c09_family_chat::CASE,
    o1_cut_recheck::CASE,
    o2_readmit::CASE,
    o3_many_writers::CASE,
    o4_sustained_writes::CASE,
    o5_lossy_sealed_folder::CASE,
    p1_put_never_waits::CASE,
    r1_concurrent_shares::CASE,
    r4_concurrent_add_remove::CASE,
    r5_removal_cut_bytes::CASE,
    r7_removal_across_revisions::CASE,
    f1_folder_members::CASE,
    w1_folder_watch::CASE,
    i1_join_by_code::CASE,
    i2_used_code::CASE,
    i3_expired_code::CASE,
    i4_wrong_tries::CASE,
    i5_replayed_code::CASE,
    i6_forged_ask::CASE,
    i7_inviter_offline::CASE,
    i8_overlapping_namespace::CASE,
    i9_inviter_overlap::CASE,
    i10_removal_lasts::CASE,
    i11_stranger_cannot_close::CASE,
    i12_removed_elsewhere::CASE,
    i13_close_keeps_answering::CASE,
    i14_join_ready::CASE,
    i15_grant_given_once::CASE,
    i16_grant_follows_the_record::CASE,
    i17_grant_follows_the_role::CASE,
    i18_two_folders_one_person::CASE,
    i19_person_let_go_takes_the_record::CASE,
    i20_writers_who_never_met::CASE,
    i21_let_go_member_invited_again::CASE,
    i22_joiners_list_follows_the_record::CASE,
    i23_joiner_holds_a_grant_for_the_inviter::CASE,
    i24_mutual_invitations_two_folders::CASE,
    i25_short_code_joins::CASE,
    i26_short_code_refused::CASE,
    n1_named_by_key::CASE,
    n2_members_read_each_other::CASE,
    c22_channel_fan_out::CASE,
    c19_checkpoint_exposes_forgery::CASE,
    c21_verified_never_unlisted::CASE,
    c20_forged_forms_refused::CASE,
    c23_live_reach::CASE,
    c24_stranger_takes_no_part::CASE,
    c26_replayed_frame_refused::CASE,
    c27_removal_rekeys::CASE,
    c28_relay_sees_ciphertext::CASE,
    c29_no_store_keeps_a_frame::CASE,
    c30_latest_under_loss::CASE,
    c31_live_edits_one_commit::CASE,
    c32_sixty_hertz::CASE,
    c34_ask_flood::CASE,
    c35_forged_flood_starves_nothing::CASE,
    c37_last_sequence::CASE,
    c38_revoked_issuer::CASE,
    c39_long_names::CASE,
    c40_clock_stepped_back::CASE,
    c41_clock_not_ratcheted::CASE,
    c42_own_emission_in_own_get::CASE,
    c43_attach_records::CASE,
    c44_attach_records_by_their_tables::CASE,
    c45_attach_values_in_bounds::CASE,
    c46_pair_code_derivations::CASE,
    c47_pair_hint_octets::CASE,
    c48_pair_gone_octets::CASE,
    c49_pair_refusal_order::CASE,
    c50_pair_one_use::CASE,
    c51_issued_list_states::CASE,
    c52_invite_list_no_token::CASE,
    d8_batched_burst::CASE,
    d9_crash_between_put_and_flush::CASE,
    d10_crash_peer_returns_entries::CASE,
    d11_no_peer_hole_is_signed::CASE,
    d12_restored_image_rolled_back::CASE,
    d13_kill_nine_loses_nothing::CASE,
    d14_failed_flush_refuses_puts::CASE,
    d15_durable_put_survives::CASE,
    d16_members_op_waits_for_flush::CASE,
    m1_puts_one_act::CASE,
    l1_lazy_history::CASE,
    q1_equivocation_evidence::CASE,
    q2_chain_tip::CASE,
    q3_fold_order::CASE,
    q4_declared_voids::CASE,
    q5_epoch_repair::CASE,
    q6_grant::CASE,
    q10_forgotten_pieces::CASE,
    ob1_any_data_by_name::CASE,
    ob2_equivocation_evidence::CASE,
    ob3_bad_digest_refused::CASE,
    ob3b_bad_kind_refused::CASE,
    ob4_offline_puts::CASE,
    ob5_kill_nine::CASE,
    ob6_restored_image_rolled_back::CASE,
    ob7_stranger_serves_pieces::CASE,
    ob8_lazy_pieces::CASE,
    ob9_batch_all_or_none::CASE,
    ob10_forgotten_not_served::CASE,
    fng1_versions_by_full_name::CASE,
    fng2_chunks_by_digest::CASE,
    fng4_forget_and_fetch_again::CASE,
    po1_removed_offline::CASE,
    po2_stolen_phone::CASE,
    po3_concurrent_removals::CASE,
    po4_three_heads_all_orders::CASE,
    po5_expired_key_old_versions::CASE,
    po6_unheld_policy_unproven::CASE,
    po7_other_bytes_at_tip::CASE,
    po8_readmit_from::CASE,
    po9_sibling_fork_all_orders::CASE,
    po10_stated_gap::CASE,
    po12_invalid_child_hides_nothing::CASE,
    po13_owner_key_revoked_ratify::CASE,
    po14_forged_hint::CASE,
    po15_readmit_not_retroactive::CASE,
    po16_removed_fresh_lane::CASE,
    po17_abandoned_reservation::CASE,
    po18_deep_proof_budget::CASE,
    po19_self_made_policy::CASE,
    po20_writer_signs_policy::CASE,
    po21_unheard_revocation_not_merged::CASE,
    fng5_unjudged_relay_judged_reader::CASE,
    ndf_2_two_heads_one_winner::CASE,
    ndf_6_members_and_withdrawal::CASE,
    ndf_7_third_member_through_collection::CASE,
    ac1_no_reader_opens_nothing::CASE,
    ac2_removed_reader::CASE,
    ac3_relay_opens_nothing::CASE,
    ac4_thousand_sealed_one_list::CASE,
    ac5_new_device_by_grant::CASE,
    ac6_moved_ciphertext::CASE,
    ac7_history_for_a_new_reader::CASE,
    ac8_who_serves_key_packets::CASE,
    ac9_tags_link_nothing::CASE,
    ac10_relabelled_key_packet::CASE,
    ac11_same_readers_new_key::CASE,
    ac12_reader_revokes_a_device::CASE,
    ac13_owner_rekeys_on_revocation::CASE,
    ac14_agree_opens_no_key_packet::CASE,
    ob11_lowest_ranked_keeps::CASE,
    ob12_forged_answers_forget_nothing::CASE,
    ob13_heads_forgets_values_only::CASE,
    po11_cut_tip_values_forgotten::CASE,
    fng4r_forget_races_fetch::CASE,
    nt1_forged_vectors_change_nothing::CASE,
    nt2_back_after_a_thousand_writes::CASE,
    nt3_idle_members_grow_quiet::CASE,
    nt4_odd_notices_do_no_harm::CASE,
    nt5_from_a_member_while_the_writer_is_away::CASE,
    nt6_killed_before_it_announced::CASE,
    nt7_every_member_holds_every_notice::CASE,
    nt8_keeping_up::CASE,
    nt9_by_name_or_by_group::CASE,
    nt10_a_follower_killed_at_random::CASE,
    nt11_restored_from_an_old_image::CASE,
    nt12_a_key_packet_from_another_member::CASE,
    nt13_what_a_removed_writer_left::CASE,
    nt14_a_stolen_tablet_revoked::CASE,
    nt15_told_once_of_each_change::CASE,
    nt16_no_name_reaches_management::CASE,
    nt17_a_poisoned_cache::CASE,
    nt18_covering_vectors_for_ever::CASE,
    nt19_a_restricted_app_hears_nothing::CASE,
    nt15_told_once_of_each_change::NDF_10,
    lv_meeting::CH1,
    lv_meeting::CH2,
    lv_meeting::CH3,
    lv_meeting::CH4,
    lv_changes::CH5,
    lv_changes::CH6,
    lv_changes::CH7,
    lv_changes::CH8,
    lv_changes::CH9,
    lv_changes::CH10,
    lv_meeting::CH11,
    lv_changes::CH12,
    lv_meeting::CH13,
    lv_hostile::CH14,
    lv_meeting::CH15,
    lv_meeting::CH16,
    lv_kept::CH17,
    lv_kept::CH18,
    lv_hostile::CH19,
    lv_hostile::CH20,
    lv_hostile::CH21,
    lv_hostile::CH22,
    lv_hostile::CH23,
    lv_kept::CH24,
    lv_hostile::CH25,
    lv_changes::CH26,
    lv_kept::NDF_1,
    lv_kept::NDF_3,
    lv_kept::NDF_4,
    jn_joining::JN1,
    jn_joining::JN2,
    jn_joining::JN3,
    jn_hostile::JN4,
    jn_hostile::JN5,
    jn_joining::JN6,
    jn_joining::JN7,
    jn_joining::JN8,
    jn_hostile::JN9,
    jn_hostile::JN10,
    jn_joining::JN11,
    jn_hostile::JN12,
    jn_joining::NDF_5,
    jn_joining::NDF_8,
];
