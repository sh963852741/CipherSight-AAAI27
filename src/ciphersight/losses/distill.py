"""蒸馏损失（P2 LUPI）：学生（仅密文）向特权教师靠拢。

  - kd_logit_loss：温度软标签 KL。
  - kd_feat_loss：页表征特征对齐（MSE on L2-normalized）。

教师输出在调用前 detach（train 循环负责）。
"""

from __future__ import annotations

import torch
import torch.nn.functional as F


def kd_logit_loss(student_logits: torch.Tensor, teacher_logits: torch.Tensor, temp: float = 2.0) -> torch.Tensor:
    s = F.log_softmax(student_logits / temp, dim=-1)
    t = F.softmax(teacher_logits / temp, dim=-1)
    return F.kl_div(s, t, reduction="batchmean") * (temp * temp)


def kd_feat_loss(student_feat: torch.Tensor, teacher_feat: torch.Tensor) -> torch.Tensor:
    s = F.normalize(student_feat, dim=-1)
    t = F.normalize(teacher_feat, dim=-1)
    return F.mse_loss(s, t)
