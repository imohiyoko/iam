package accesshistory

// SetNext は次に読む監査ログの seq を置く（試験用）。
func (s *Service) SetNext(seq int64) { s.next = seq }
