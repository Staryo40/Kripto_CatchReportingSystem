from actor.audience.audience import Audience
from crypto.masking import kkp_mask


class KKP(Audience):
    def mask(self, b, mask_key, mid):
        return kkp_mask(mask_key, mid)
