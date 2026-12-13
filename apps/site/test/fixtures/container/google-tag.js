// A short stand-in for the container file of GTM-KW2ZCGC3, not a copy of the
// live file (plan 2026-12-12-site-analytics Task 2). It holds the strings that
// containerReport reads: the container id, one Google tag, and its destination.
// The two tag entries are cut, unchanged, from the live file of
// 2026-12-13T02:54:58Z: the Google tag is `__gct` with `vtp_trackingId`, beside
// `__dest_ga` with `vtp_destinationId`. An earlier fixture used a tag name
// that the live file does not hold; this shape replaces it.
export const data =
  '{"resource":{"version":"3","macros":[{"function":"__e"},{"function":"__u","vtp_component":"URL"}],"tags":[{"function":"__dest_ga","vtp_destinationId":"G-K7J07TSRRQ","vtp_ignoreDupeGtagConfigCalls":true,"vtp_enableVariablesInDestinationId":true,"tag_id":1},{"function":"__gct","vtp_trackingId":"G-K7J07TSRRQ","vtp_sessionDuration":0,"tag_id":4}],"predicates":[{"function":"_eq","arg0":["macro",0],"arg1":"gtm.js"}]},"container":"GTM-KW2ZCGC3"}';
