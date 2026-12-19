from actor.audience.audience import Audience
from crypto.masking import scientist_masks


class Scientists(Audience):
    def mask(self, b, mask_key, mid):
        return scientist_masks(mask_key, mid)[b.count - 2]
