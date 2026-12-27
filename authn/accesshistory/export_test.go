package accesshistory

// SetNext は次に読む監査ログの seq を置く（試験用）。
func (s *Service) SetNext(seq int64) { s.next = seq }

// Next は次に読む位置。
func Next(s *Service) int64 { return s.next }

// MaxOtherAttempts は Storage の障害などで飛ばすまでに試す回数。
const MaxOtherAttempts = maxOtherAttempts
