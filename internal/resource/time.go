package resource

import "time"

var timeNowUTC = func() time.Time { return time.Now().UTC() }
